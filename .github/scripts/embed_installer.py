#!/usr/bin/env python3
"""Embed DoubaoTableHook.exe directly into the official Doubao IME Inno Setup 6.7.0 installer.

Instead of unpacking and recompiling the 300 MB solid LZMA payload (which would lose or risk
breaking Doubao's compiled Pascal [Code] script), this tool performs an in-place container update:

1. Appends DoubaoTableHook.exe as an independent LZMA1 chunk (with its own 'zlb\\x1a' header)
   immediately after the original solid data stream in Offset1.
2. Appends a matching TSetupFileLocationEntry (89 bytes, Flags=0x10 foChunkCompressed) to Block 1.
3. Updates Block 0 metadata:
   - Adds a [Files] entry installing DoubaoTableHook.exe to {app}\\DoubaoTableHook.exe
     (cloned from {app}\\bootstrap\\ImeWatchdog.exe, keeping ignoreversion + restartreplace).
   - Adds a [Run] entry launching {app}\\DoubaoTableHook.exe --autostart after commit
     (Check=ShouldRunPostCommit, ShowCmd=SW_SHOWNORMAL, Wait=rwNoWait, Options=0x0000 so it
     inherits installer elevation without a second UAC prompt).
   - Prepends an [UninstallRun] entry calling DoubaoTableHook.exe --uninstall before Doubao
     stops its services and deletes {app}, so the tray exits cleanly and removes its scheduled task.
4. Recompresses Block 0 and Block 1 with Inno Setup's CRC32-framed LZMA1 blocks, updates the
   SetupLdr offset table ('rDlPtS' v2 + CRC32), strips the invalidated Authenticode signature,
   and recomputes the PE Optional Header CheckSum.
5. Runs a full independent round-trip verification on the output installer.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import lzma
import os
from pathlib import Path
import struct
import sys
import zlib


INNO_SETUP_DATA_VERSION = b"Inno Setup Setup Data (6.7.0)"
SETUP_LDR_OFFSET_TABLE_ID = b"rDlPtS\xcd\xe6\xd7{\x0b*"
ZLB_MAGIC = b"zlb\x1a"

# Inno Setup 6.7.0 metadata record shapes (verified byte-for-byte against v1.1.1.12 installer)
SETUP_HEADER_STRINGS = 43
SETUP_HEADER_FIXED_LEN = 162
LANGUAGE_STRINGS = 8
LANGUAGE_FIXED_LEN = 19
CUSTOM_MESSAGE_STRINGS = 2
CUSTOM_MESSAGE_FIXED_LEN = 4
FILE_ENTRY_STRINGS = 11
FILE_ENTRY_FIXED_LEN = 100
FILE_ENTRY_LOCATION_OFFSET = 73  # int32 LocationEntry inside the 100-byte fixed tail
REGISTRY_STRINGS = 10
REGISTRY_FIXED_LEN = 25
DELETE_STRINGS = 8
DELETE_FIXED_LEN = 17
RUN_STRINGS = 14
RUN_FIXED_LEN = 23  # MinVersion(8) + OnlyBelowVersion(8) + ShowCmd(4) + Wait(1) + Options(2)
FILE_LOCATION_ENTRY_SIZE = 89

# TSetupFileLocationEntry.Flags bitmask
FO_CHUNK_COMPRESSED = 0x10

# TSetupRunEntry constants
SW_HIDE = 0
SW_SHOWNORMAL = 1
RW_WAIT_UNTIL_TERMINATED = 0
RW_NO_WAIT = 1

# LZMA1 properties matching the official installer
META_LZMA_PROPS = b"\x5d\x00\x00\x20\x00"  # lc=3, lp=0, pb=2, dict=2 MiB (Block 0 & Block 1)
DATA_LZMA_PROPS = b"\x5d\x00\x00\x80\x00"  # lc=3, lp=0, pb=2, dict=8 MiB (Offset1 file chunks)

HOOK_DEST_NAME = r"{app}\DoubaoTableHook.exe"
HOOK_RUN_PARAMS = "--autostart"
HOOK_RUN_CHECK = "ShouldRunPostCommit"
HOOK_UNINSTALL_NAME = "{cmd}"
HOOK_UNINSTALL_PARAMS = r'/c if exist "{app}\DoubaoTableHook.exe" "{app}\DoubaoTableHook.exe" --uninstall'
TEMPLATE_FILE_DEST = r"{app}\bootstrap\ImeWatchdog.exe"
TEMPLATE_RUN_NAME = r"{app}\bootstrap\ImeWatchdog.exe"
TEMPLATE_UNINSTALL_NAME = "{cmd}"

# Windows FILETIME epoch delta: 1601-01-01 to 1970-01-01 in 100ns ticks
FILETIME_EPOCH_OFFSET = 116444736000000000
STREAM_COPY_CHUNK = 4 * 1024 * 1024


class EmbedError(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise EmbedError(message)


def crc32_u32(data: bytes | bytearray | memoryview) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def decode_lzma_props(props: bytes) -> list[dict[str, int]]:
    require(len(props) == 5, f"expected 5-byte LZMA1 properties, got {len(props)}")
    lc_lp_pb = props[0]
    require(lc_lp_pb < 225, f"invalid LZMA1 lc/lp/pb byte 0x{lc_lp_pb:02x}")
    lc = lc_lp_pb % 9
    rem = lc_lp_pb // 9
    lp = rem % 5
    pb = rem // 5
    dict_size, = struct.unpack_from("<I", props, 1)
    return [{"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb, "dict_size": dict_size}]


def compress_lzma1(data: bytes, props: bytes) -> bytes:
    filters = decode_lzma_props(props)
    compressor = lzma.LZMACompressor(format=lzma.FORMAT_RAW, filters=filters)
    compressed = compressor.compress(data) + compressor.flush()
    return props + compressed


def decompress_lzma1(payload: bytes) -> bytes:
    require(len(payload) >= 5, "truncated LZMA1 stream")
    filters = decode_lzma_props(payload[:5])
    decompressor = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters)
    out = decompressor.decompress(payload[5:])
    require(decompressor.eof and not decompressor.unused_data, "incomplete or trailing LZMA1 stream")
    return out


def read_framed_block(fh, *, decompress: bool = True) -> tuple[bytes, int]:
    """Read an Inno Setup 6.4+ CRC32-framed block (13-byte header + 4096-byte CRC chunks)."""
    start_pos = fh.tell()
    hdr = fh.read(13)
    require(len(hdr) == 13, f"truncated block header at 0x{start_pos:x}")
    hdr_crc, stored_size, compressed = struct.unpack("<IQB", hdr)
    require(crc32_u32(hdr[4:]) == hdr_crc, f"block header CRC mismatch at 0x{start_pos:x}")
    require(compressed in (0, 1), f"invalid compressed flag {compressed} at 0x{start_pos:x}")

    chunks = bytearray()
    remaining = stored_size
    while remaining > 0:
        require(remaining > 4, f"truncated chunk CRC at 0x{fh.tell():x}")
        chunk_crc_bytes = fh.read(4)
        require(len(chunk_crc_bytes) == 4, "unexpected EOF reading chunk CRC")
        expected_crc, = struct.unpack("<I", chunk_crc_bytes)
        remaining -= 4
        take = min(4096, remaining)
        chunk = fh.read(take)
        require(len(chunk) == take, "unexpected EOF reading chunk data")
        require(crc32_u32(chunk) == expected_crc, f"chunk CRC mismatch at 0x{fh.tell() - take:x}")
        chunks.extend(chunk)
        remaining -= take

    raw_bytes = bytes(chunks)
    if decompress and compressed:
        raw_bytes = decompress_lzma1(raw_bytes)
    return raw_bytes, fh.tell() - start_pos


def write_framed_block(raw_data: bytes, props: bytes = META_LZMA_PROPS) -> bytes:
    """Compress and frame raw_data into Inno Setup 6.4+ CRC32-framed LZMA1 block format."""
    payload = compress_lzma1(raw_data, props)
    framed = bytearray()
    for offset in range(0, len(payload), 4096):
        chunk = payload[offset:offset + 4096]
        framed.extend(struct.pack("<I", crc32_u32(chunk)))
        framed.extend(chunk)
    meta = struct.pack("<QB", len(framed), 1)
    header = struct.pack("<I", crc32_u32(meta)) + meta
    return header + bytes(framed)


def read_len_bytes(buf: bytes, pos: int) -> tuple[bytes, int]:
    require(pos + 4 <= len(buf), f"unexpected EOF reading string length at 0x{pos:x}")
    length, = struct.unpack_from("<I", buf, pos)
    end = pos + 4 + length
    require(end <= len(buf), f"string length {length} exceeds buffer at 0x{pos:x}")
    return buf[pos + 4:end], end


def encode_u16_str(value: str) -> bytes:
    encoded = value.encode("utf-16le")
    return struct.pack("<I", len(encoded)) + encoded


def read_record_strings(buf: bytes, pos: int, count: int) -> tuple[list[str], int]:
    items = []
    for _ in range(count):
        raw, pos = read_len_bytes(buf, pos)
        require(len(raw) % 2 == 0, f"odd UTF-16LE byte length {len(raw)} at 0x{pos:x}")
        items.append(raw.decode("utf-16le"))
    return items, pos


def encode_record(strings: list[str], fixed: bytes) -> bytes:
    out = bytearray()
    for s in strings:
        out.extend(encode_u16_str(s))
    out.extend(fixed)
    return bytes(out)


@dataclass
class PEInfo:
    pe_offset: int
    checksum_offset: int
    security_dir_offset: int
    security_offset: int
    security_size: int
    end_of_sections: int


def parse_pe32(data: bytes) -> PEInfo:
    require(len(data) >= 64 and data[:2] == b"MZ", "missing DOS MZ header")
    pe_offset, = struct.unpack_from("<I", data, 0x3C)
    require(64 <= pe_offset <= len(data) - 24, "invalid PE offset")
    require(data[pe_offset:pe_offset + 4] == b"PE\0\0", "missing PE signature")
    machine, nsec, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, pe_offset + 4)
    require(machine == 0x014C, f"expected i386 Inno SetupLdr PE32, got machine 0x{machine:04x}")
    opt_offset = pe_offset + 24
    magic, = struct.unpack_from("<H", data, opt_offset)
    require(magic == 0x010B and opt_size >= 136, "expected PE32 optional header with data directories")
    checksum_offset = opt_offset + 64
    num_dd, = struct.unpack_from("<I", data, opt_offset + 92)
    require(num_dd > 4, "PE32 optional header missing Security Directory")
    security_dir_offset = opt_offset + 96 + 4 * 8
    security_offset, security_size = struct.unpack_from("<II", data, security_dir_offset)

    sec_table = opt_offset + opt_size
    end_of_sections = 0
    for i in range(nsec):
        _, _, raw_size, raw_off = struct.unpack_from("<4I", data, sec_table + i * 40 + 8)
        if raw_off + raw_size > end_of_sections:
            end_of_sections = raw_off + raw_size
    return PEInfo(
        pe_offset=pe_offset,
        checksum_offset=checksum_offset,
        security_dir_offset=security_dir_offset,
        security_offset=security_offset,
        security_size=security_size,
        end_of_sections=end_of_sections,
    )


@dataclass
class OffsetTable:
    table_offset: int
    version: int
    total_size: int
    offset_exe: int
    uncompressed_size_exe: int
    crc_exe: int
    offset0: int
    offset1: int
    reserved: int

    def pack(self) -> bytes:
        body = struct.pack(
            "<12sIQQIIQQI",
            SETUP_LDR_OFFSET_TABLE_ID,
            self.version,
            self.total_size,
            self.offset_exe,
            self.uncompressed_size_exe,
            self.crc_exe,
            self.offset0,
            self.offset1,
            self.reserved,
        )
        assert len(body) == 60
        return body + struct.pack("<I", crc32_u32(body))


def parse_offset_table(pe_stub: bytes) -> OffsetTable:
    idx = pe_stub.find(SETUP_LDR_OFFSET_TABLE_ID)
    require(idx != -1, "missing Inno SetupLdr rDlPtS offset table")
    require(pe_stub.find(SETUP_LDR_OFFSET_TABLE_ID, idx + 1) == -1,
            "ambiguous duplicate rDlPtS offset tables")
    require(idx + 64 <= len(pe_stub), "truncated rDlPtS offset table")
    raw = pe_stub[idx:idx + 64]
    _, version, total_size, offset_exe, uncomp_exe, crc_exe, offset0, offset1, reserved, table_crc = (
        struct.unpack("<12sIQQIIQQII", raw)
    )
    require(version == 2, f"expected SetupLdrOffsetTable version 2, got {version}")
    require(crc32_u32(raw[:60]) == table_crc, "SetupLdrOffsetTable CRC32 mismatch")
    return OffsetTable(
        table_offset=idx,
        version=version,
        total_size=total_size,
        offset_exe=offset_exe,
        uncompressed_size_exe=uncomp_exe,
        crc_exe=crc_exe,
        offset0=offset0,
        offset1=offset1,
        reserved=reserved,
    )


@dataclass
class ParsedBlock0:
    raw: bytes
    counts_offset: int
    counts: list[int]  # 17 uint32 entry counts
    files_start: int
    files_end: int
    file_entries: list[tuple[list[str], bytes]]
    runs_start: int
    runs_end: int
    run_entries: list[tuple[list[str], bytes]]
    uninstall_runs_start: int
    uninstall_runs_end: int
    uninstall_run_entries: list[tuple[list[str], bytes]]


def parse_block0(b0: bytes) -> ParsedBlock0:
    pos = 0
    for _ in range(SETUP_HEADER_STRINGS):
        _, pos = read_len_bytes(b0, pos)

    counts_offset = pos
    require(counts_offset + SETUP_HEADER_FIXED_LEN <= len(b0), "truncated SetupHeader")
    counts = list(struct.unpack_from("<17I", b0, counts_offset))
    (
        n_lang, n_cmsg, n_perm, n_type, n_comp, n_task, n_dir, n_issig,
        n_file, n_file_loc, n_icon, n_ini, n_reg, n_idel, n_udel, n_run, n_urun,
    ) = counts
    require(
        (n_perm, n_type, n_comp, n_task, n_dir, n_issig, n_icon, n_ini) == (0, 0, 0, 0, 0, 0, 0, 0),
        f"unexpected non-empty optional Inno Setup sections: {counts}",
    )
    pos += SETUP_HEADER_FIXED_LEN

    for _ in range(n_lang):
        for _ in range(LANGUAGE_STRINGS):
            _, pos = read_len_bytes(b0, pos)
        pos += LANGUAGE_FIXED_LEN

    for _ in range(n_cmsg):
        for _ in range(CUSTOM_MESSAGE_STRINGS):
            _, pos = read_len_bytes(b0, pos)
        pos += CUSTOM_MESSAGE_FIXED_LEN

    files_start = pos
    file_entries: list[tuple[list[str], bytes]] = []
    for idx in range(n_file):
        strs, pos = read_record_strings(b0, pos, FILE_ENTRY_STRINGS)
        require(pos + FILE_ENTRY_FIXED_LEN <= len(b0), f"truncated FileEntry {idx}")
        fixed = b0[pos:pos + FILE_ENTRY_FIXED_LEN]
        pos += FILE_ENTRY_FIXED_LEN
        loc_idx, = struct.unpack_from("<i", fixed, FILE_ENTRY_LOCATION_OFFSET)
        if idx == 0:
            require(loc_idx == -1, f"expected FileEntry[0] (uninstaller) LocationEntry=-1, got {loc_idx}")
        else:
            require(0 <= loc_idx < n_file_loc,
                    f"FileEntry[{idx}] LocationEntry {loc_idx} out of range 0..{n_file_loc - 1}")
        file_entries.append((strs, fixed))
    files_end = pos

    for _ in range(n_reg):
        _, pos = read_record_strings(b0, pos, REGISTRY_STRINGS)
        pos += REGISTRY_FIXED_LEN

    for _ in range(n_idel + n_udel):
        _, pos = read_record_strings(b0, pos, DELETE_STRINGS)
        pos += DELETE_FIXED_LEN

    runs_start = pos
    run_entries: list[tuple[list[str], bytes]] = []
    for idx in range(n_run):
        strs, pos = read_record_strings(b0, pos, RUN_STRINGS)
        require(pos + RUN_FIXED_LEN <= len(b0), f"truncated RunEntry {idx}")
        fixed = b0[pos:pos + RUN_FIXED_LEN]
        pos += RUN_FIXED_LEN
        run_entries.append((strs, fixed))
    runs_end = pos

    uninstall_runs_start = pos
    uninstall_run_entries: list[tuple[list[str], bytes]] = []
    for idx in range(n_urun):
        strs, pos = read_record_strings(b0, pos, RUN_STRINGS)
        require(pos + RUN_FIXED_LEN <= len(b0), f"truncated UninstallRunEntry {idx}")
        fixed = b0[pos:pos + RUN_FIXED_LEN]
        pos += RUN_FIXED_LEN
        uninstall_run_entries.append((strs, fixed))
    uninstall_runs_end = pos

    # Validate tail: 5 wizard image arrays + DecompressorDLL length
    tail_pos = uninstall_runs_end
    for img_idx in range(5):
        require(tail_pos + 4 <= len(b0), f"truncated wizard image list {img_idx}")
        img_count, = struct.unpack_from("<I", b0, tail_pos)
        tail_pos += 4
        require(img_count <= 32, f"unexpected wizard image count {img_count}")
        for _ in range(img_count):
            _, tail_pos = read_len_bytes(b0, tail_pos)
    _, tail_pos = read_len_bytes(b0, tail_pos)  # DecompressorDLL
    require(tail_pos == len(b0),
            f"Block 0 parse ended at 0x{tail_pos:x}, expected exact end 0x{len(b0):x}")

    return ParsedBlock0(
        raw=b0,
        counts_offset=counts_offset,
        counts=counts,
        files_start=files_start,
        files_end=files_end,
        file_entries=file_entries,
        runs_start=runs_start,
        runs_end=runs_end,
        run_entries=run_entries,
        uninstall_runs_start=uninstall_runs_start,
        uninstall_runs_end=uninstall_runs_end,
        uninstall_run_entries=uninstall_run_entries,
    )


def compute_pe_checksum(path: Path, checksum_offset: int) -> int:
    """Compute standard Windows PE CheckSum (16-bit carry-folded sum + file length)."""
    file_size = path.stat().st_size
    checksum = 0
    pos = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(STREAM_COPY_CHUNK)
            if not chunk:
                break
            buf = bytearray(chunk)
            # Zero out the 4-byte CheckSum field if it falls in this chunk
            if pos <= checksum_offset < pos + len(buf):
                rel = checksum_offset - pos
                for i in range(4):
                    if rel + i < len(buf):
                        buf[rel + i] = 0
            elif checksum_offset < pos < checksum_offset + 4:
                for i in range(checksum_offset + 4 - pos):
                    if i < len(buf):
                        buf[i] = 0
            if len(buf) % 2 == 1:
                buf.append(0)
            # Sum uint16 words using memoryview + fold carries periodically
            words = memoryview(buf).cast("H")
            # Process in slices so Python sum stays fast and compact
            for start in range(0, len(words), 65536):
                checksum += sum(words[start:start + 65536])
                checksum = (checksum & 0xFFFF) + (checksum >> 16)
            pos += len(chunk)
    checksum = (checksum & 0xFFFF) + (checksum >> 16)
    checksum = (checksum & 0xFFFF) + (checksum >> 16)
    return (checksum + file_size) & 0xFFFFFFFF


def unix_mtime_to_filetime(mtime_sec: float) -> int:
    return int(mtime_sec * 10_000_000) + FILETIME_EPOCH_OFFSET


def build_file_location_entry(
    *,
    start_offset: int,
    original_size: int,
    chunk_compressed_size: int,
    sha256_digest: bytes,
    timestamp_filetime: int,
    flags: int = FO_CHUNK_COMPRESSED,
) -> bytes:
    require(len(sha256_digest) == 32, "SHA-256 digest must be 32 bytes")
    entry = struct.pack(
        "<iiQQQQ32sQIIB",
        0,  # FirstSlice
        0,  # LastSlice
        start_offset,
        0,  # ChunkSuboffset
        original_size,
        chunk_compressed_size,
        sha256_digest,
        timestamp_filetime,
        0,  # FileVersionMS
        0,  # FileVersionLS
        flags,
    )
    assert len(entry) == FILE_LOCATION_ENTRY_SIZE
    return entry


def embed_installer(base_path: Path, hook_path: Path, output_path: Path) -> None:
    require(base_path.is_file(), f"base installer not found: {base_path}")
    require(hook_path.is_file(), f"hook executable not found: {hook_path}")
    require(base_path.resolve() != output_path.resolve(), "output path must differ from base installer")

    hook_bytes = hook_path.read_bytes()
    require(len(hook_bytes) > 64 and hook_bytes[:2] == b"MZ",
            f"hook payload is not a Windows PE executable: {hook_path}")
    hook_sha256 = hashlib.sha256(hook_bytes).digest()
    hook_mtime = unix_mtime_to_filetime(hook_path.stat().st_mtime)

    base_size = base_path.stat().st_size
    with base_path.open("rb") as fh:
        pe_head = fh.read(4096)
        pe = parse_pe32(pe_head)
        require(pe.end_of_sections < base_size, "base installer has no Inno Setup overlay")

        fh.seek(0)
        pe_stub = bytearray(fh.read(pe.end_of_sections))
        table = parse_offset_table(bytes(pe_stub))

        require(table.offset1 == pe.end_of_sections,
                f"Offset1 (0x{table.offset1:x}) != PE end_of_sections (0x{pe.end_of_sections:x})")
        require(table.offset1 < table.offset0 < table.offset_exe < table.total_size <= base_size,
                "invalid Inno Setup offset ordering")

        fh.seek(table.offset1)
        require(fh.read(4) == ZLB_MAGIC, "missing zlb\\x1a magic at Offset1")

        fh.seek(table.offset0)
        version_header = fh.read(64)
        require(version_header.startswith(INNO_SETUP_DATA_VERSION + b"\x00"),
                f"unsupported Inno Setup version header: {version_header.rstrip(b'\\x00')!r}")
        enc_header = fh.read(53)
        require(len(enc_header) == 53 and crc32_u32(enc_header[4:]) == struct.unpack_from("<I", enc_header, 0)[0],
                "invalid Inno Setup 6.7.0 encryption header")

        b0_raw, _ = read_framed_block(fh, decompress=True)
        b1_raw, _ = read_framed_block(fh, decompress=True)
        require(fh.tell() == table.offset_exe,
                f"end of Block 1 (0x{fh.tell():x}) != OffsetEXE (0x{table.offset_exe:x})")

        # Validate Setup.e32 framed block integrity and copy raw bytes verbatim
        setup_exe_len = table.total_size - table.offset_exe
        fh.seek(table.offset_exe)
        _, checked_exe_len = read_framed_block(fh, decompress=False)
        require(checked_exe_len == setup_exe_len,
                f"Setup.e32 block length 0x{checked_exe_len:x} != expected 0x{setup_exe_len:x}")
        fh.seek(table.offset_exe)
        setup_exe_framed = fh.read(setup_exe_len)

    parsed_b0 = parse_block0(b0_raw)
    orig_num_file_locs = parsed_b0.counts[9]
    require(len(b1_raw) == orig_num_file_locs * FILE_LOCATION_ENTRY_SIZE,
            f"Block 1 size {len(b1_raw)} != {orig_num_file_locs} * {FILE_LOCATION_ENTRY_SIZE}")

    # Prevent accidental double embedding
    for strs, _ in parsed_b0.file_entries:
        require(strs[1].lower() != HOOK_DEST_NAME.lower(),
                f"base installer already contains {HOOK_DEST_NAME}")

    # Find template entries to clone exact flags/versions from the official installer
    template_file = next(
        ((strs, fixed) for strs, fixed in parsed_b0.file_entries if strs[1].lower() == TEMPLATE_FILE_DEST.lower()),
        None,
    )
    require(template_file is not None, f"template [Files] entry not found: {TEMPLATE_FILE_DEST}")

    template_run = next(
        ((strs, fixed) for strs, fixed in parsed_b0.run_entries if strs[0].lower() == TEMPLATE_RUN_NAME.lower()),
        None,
    )
    require(template_run is not None, f"template [Run] entry not found: {TEMPLATE_RUN_NAME}")

    template_uninst = next(
        ((strs, fixed) for strs, fixed in parsed_b0.uninstall_run_entries
         if strs[0].lower() == TEMPLATE_UNINSTALL_NAME.lower()),
        None,
    )
    require(template_uninst is not None, f"template [UninstallRun] entry not found: {TEMPLATE_UNINSTALL_NAME}")

    # 1. Compress DoubaoTableHook.exe as an independent LZMA1 chunk appended to Offset1
    hook_lzma = compress_lzma1(hook_bytes, DATA_LZMA_PROPS)
    new_chunk_stream = ZLB_MAGIC + hook_lzma
    orig_data_size = table.offset0 - table.offset1
    new_loc_index = orig_num_file_locs

    new_loc_entry = build_file_location_entry(
        start_offset=orig_data_size,
        original_size=len(hook_bytes),
        chunk_compressed_size=len(hook_lzma),
        sha256_digest=hook_sha256,
        timestamp_filetime=hook_mtime,
        flags=FO_CHUNK_COMPRESSED,
    )
    new_b1_raw = b1_raw + new_loc_entry

    # 2. Construct new [Files], [Run], and [UninstallRun] records
    file_strs = list(template_file[0])
    file_strs[1] = HOOK_DEST_NAME
    file_fixed = bytearray(template_file[1])
    struct.pack_into("<i", file_fixed, FILE_ENTRY_LOCATION_OFFSET, new_loc_index)
    new_file_record = encode_record(file_strs, bytes(file_fixed))

    run_strs = [""] * RUN_STRINGS
    run_strs[0] = HOOK_DEST_NAME
    run_strs[1] = HOOK_RUN_PARAMS
    run_strs[10] = HOOK_RUN_CHECK
    run_fixed = bytearray(template_run[1])
    # MinVersion(8) + OnlyBelowVersion(8) + ShowCmd(4) + Wait(1) + Options(2)
    # Use Options=0x0000 (NOT roRunAsOriginalUser) so elevated Setup launches DoubaoTableHook
    # directly as Administrator without triggering a second UAC prompt.
    struct.pack_into("<IBH", run_fixed, 16, SW_SHOWNORMAL, RW_NO_WAIT, 0x0000)
    new_run_record = encode_record(run_strs, bytes(run_fixed))

    uninst_strs = [""] * RUN_STRINGS
    uninst_strs[0] = HOOK_UNINSTALL_NAME
    uninst_strs[1] = HOOK_UNINSTALL_PARAMS
    uninst_fixed = bytearray(template_uninst[1])
    struct.pack_into("<IBH", uninst_fixed, 16, SW_HIDE, RW_WAIT_UNTIL_TERMINATED, 0x0000)
    new_uninst_record = encode_record(uninst_strs, bytes(uninst_fixed))

    # 3. Splice updated records and counts into Block 0
    new_counts = list(parsed_b0.counts)
    new_counts[8] += 1   # NumFileEntries
    new_counts[9] += 1   # NumFileLocationEntries
    new_counts[15] += 1  # NumRunEntries
    new_counts[16] += 1  # NumUninstallRunEntries

    b0_prefix = bytearray(b0_raw[:parsed_b0.files_end])
    struct.pack_into("<17I", b0_prefix, parsed_b0.counts_offset, *new_counts)

    new_b0_raw = (
        bytes(b0_prefix)
        + new_file_record
        + b0_raw[parsed_b0.files_end:parsed_b0.runs_end]
        + new_run_record
        + new_uninst_record  # Prepend to UninstallRun so hook exits before Doubao stops services
        + b0_raw[parsed_b0.uninstall_runs_start:]
    )

    # Sanity-check our rebuilt Block 0 before compressing
    rechecked = parse_block0(new_b0_raw)
    require(rechecked.counts[8] == parsed_b0.counts[8] + 1, "rebuilt NumFileEntries mismatch")
    require(rechecked.counts[9] == parsed_b0.counts[9] + 1, "rebuilt NumFileLocationEntries mismatch")
    require(rechecked.counts[15] == parsed_b0.counts[15] + 1, "rebuilt NumRunEntries mismatch")
    require(rechecked.counts[16] == parsed_b0.counts[16] + 1, "rebuilt NumUninstallRunEntries mismatch")

    new_b0_framed = write_framed_block(new_b0_raw, META_LZMA_PROPS)
    new_b1_framed = write_framed_block(new_b1_raw, META_LZMA_PROPS)

    # 4. Compute new offsets and patch SetupLdr PE stub (strip invalidated Authenticode signature)
    new_offset0 = table.offset1 + orig_data_size + len(new_chunk_stream)
    new_offset_exe = new_offset0 + len(version_header) + len(enc_header) + len(new_b0_framed) + len(new_b1_framed)
    new_total_size = new_offset_exe + len(setup_exe_framed)

    new_table = OffsetTable(
        table_offset=table.table_offset,
        version=table.version,
        total_size=new_total_size,
        offset_exe=new_offset_exe,
        uncompressed_size_exe=table.uncompressed_size_exe,
        crc_exe=table.crc_exe,
        offset0=new_offset0,
        offset1=table.offset1,
        reserved=table.reserved,
    )
    pe_stub[table.table_offset:table.table_offset + 64] = new_table.pack()
    # Clear Security Directory (Authenticode signature is stripped) and temporary CheckSum=0
    struct.pack_into("<II", pe_stub, pe.security_dir_offset, 0, 0)
    struct.pack_into("<I", pe_stub, pe.checksum_offset, 0)

    # 5. Stream-write output file atomically via a temp sibling, then patch final PE CheckSum
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = output_path.with_name(output_path.name + ".tmp")
    try:
        with base_path.open("rb") as src, tmp_path.open("wb") as dst:
            dst.write(pe_stub)
            src.seek(table.offset1)
            remaining = orig_data_size
            while remaining > 0:
                chunk = src.read(min(STREAM_COPY_CHUNK, remaining))
                require(bool(chunk), "unexpected EOF copying original installer payload")
                dst.write(chunk)
                remaining -= len(chunk)
            dst.write(new_chunk_stream)
            dst.write(version_header)
            dst.write(enc_header)
            dst.write(new_b0_framed)
            dst.write(new_b1_framed)
            dst.write(setup_exe_framed)

        require(tmp_path.stat().st_size == new_total_size,
                f"written size {tmp_path.stat().st_size} != expected {new_total_size}")

        final_checksum = compute_pe_checksum(tmp_path, pe.checksum_offset)
        with tmp_path.open("r+b") as dst:
            dst.seek(pe.checksum_offset)
            dst.write(struct.pack("<I", final_checksum))

        os.replace(tmp_path, output_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def verify_embedded_installer(installer_path: Path, expected_hook_path: Path) -> dict[str, int]:
    """Independently parse and verify every structural invariant of the patched installer."""
    require(installer_path.is_file(), f"installer not found: {installer_path}")
    require(expected_hook_path.is_file(), f"expected hook EXE not found: {expected_hook_path}")
    expected_hook = expected_hook_path.read_bytes()
    expected_sha = hashlib.sha256(expected_hook).digest()
    file_size = installer_path.stat().st_size

    with installer_path.open("rb") as fh:
        pe = parse_pe32(fh.read(4096))
        require(pe.security_offset == 0 and pe.security_size == 0,
                "patched installer must have cleared Security Directory")

        fh.seek(pe.checksum_offset)
        stored_checksum, = struct.unpack("<I", fh.read(4))
        computed_checksum = compute_pe_checksum(installer_path, pe.checksum_offset)
        require(stored_checksum == computed_checksum,
                f"PE CheckSum mismatch: stored 0x{stored_checksum:08x}, computed 0x{computed_checksum:08x}")

        fh.seek(0)
        pe_stub = fh.read(pe.end_of_sections)
        table = parse_offset_table(pe_stub)
        require(table.total_size == file_size,
                f"TotalSize {table.total_size} != actual file size {file_size}")
        require(table.offset1 == pe.end_of_sections, "Offset1 != PE end_of_sections")

        # Verify Block 0, Block 1, and Setup.e32 framed blocks
        fh.seek(table.offset0)
        version_header = fh.read(64)
        require(version_header.startswith(INNO_SETUP_DATA_VERSION + b"\x00"),
                "invalid Inno Setup version header")
        enc_header = fh.read(53)
        require(crc32_u32(enc_header[4:]) == struct.unpack_from("<I", enc_header, 0)[0],
                "encryption header CRC32 mismatch")
        b0_raw, _ = read_framed_block(fh, decompress=True)
        b1_raw, _ = read_framed_block(fh, decompress=True)
        require(fh.tell() == table.offset_exe, "Block 1 end != OffsetEXE")
        _, setup_exe_len = read_framed_block(fh, decompress=False)
        require(table.offset_exe + setup_exe_len == table.total_size, "Setup.e32 end != TotalSize")

        parsed = parse_block0(b0_raw)
        num_locs = parsed.counts[9]
        require(len(b1_raw) == num_locs * FILE_LOCATION_ENTRY_SIZE, "Block 1 entry size mismatch")

        # 1. Verify original solid chunk entry 0 is still intact and matches its SHA-256
        loc0 = b1_raw[:FILE_LOCATION_ENTRY_SIZE]
        _, _, start0, sub0, orig0, _, sha0, _, _, _, flags0 = struct.unpack("<iiQQQQ32sQIIB", loc0)
        require(start0 == 0 and sub0 == 0 and flags0 == FO_CHUNK_COMPRESSED,
                "unexpected original FileLocationEntry[0]")
        fh.seek(table.offset1 + start0)
        require(fh.read(4) == ZLB_MAGIC, "missing zlb\\x1a magic for original solid chunk")
        props0 = fh.read(5)
        dec0 = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=decode_lzma_props(props0))
        entry0_data = dec0.decompress(fh.read(65536), max_length=orig0)
        require(len(entry0_data) == orig0 and hashlib.sha256(entry0_data).digest() == sha0,
                "original solid chunk entry 0 failed decompression or SHA-256 check")

        # 2. Verify embedded DoubaoTableHook.exe [Files] entry and compressed chunk
        hook_files = [
            (strs, fixed) for strs, fixed in parsed.file_entries
            if strs[1].lower() == HOOK_DEST_NAME.lower()
        ]
        require(len(hook_files) == 1, f"expected 1 {HOOK_DEST_NAME} [Files] entry, found {len(hook_files)}")
        hook_loc_idx, = struct.unpack_from("<i", hook_files[0][1], FILE_ENTRY_LOCATION_OFFSET)
        require(0 <= hook_loc_idx < num_locs, "embedded hook LocationEntry out of range")

        loc_raw = b1_raw[hook_loc_idx * FILE_LOCATION_ENTRY_SIZE:(hook_loc_idx + 1) * FILE_LOCATION_ENTRY_SIZE]
        fs, ls, start_off, sub_off, orig_sz, comp_sz, sha, _, _, _, flags = struct.unpack(
            "<iiQQQQ32sQIIB", loc_raw
        )
        require(fs == 0 and ls == 0 and sub_off == 0 and flags == FO_CHUNK_COMPRESSED,
                "invalid embedded FileLocationEntry flags or slice metadata")
        require(orig_sz == len(expected_hook) and sha == expected_sha,
                "embedded FileLocationEntry size or SHA-256 does not match hook EXE")

        fh.seek(table.offset1 + start_off)
        require(fh.read(4) == ZLB_MAGIC, "missing zlb\\x1a magic for embedded hook chunk")
        compressed_chunk = fh.read(comp_sz)
        require(len(compressed_chunk) == comp_sz, "truncated embedded hook chunk")
        extracted_hook = decompress_lzma1(compressed_chunk)
        require(extracted_hook == expected_hook,
                "decompressed embedded DoubaoTableHook.exe differs from source EXE")

        # 3. Verify [Run] entry
        hook_runs = [
            (strs, fixed) for strs, fixed in parsed.run_entries
            if strs[0].lower() == HOOK_DEST_NAME.lower()
        ]
        require(len(hook_runs) == 1, f"expected 1 [Run] entry for {HOOK_DEST_NAME}, found {len(hook_runs)}")
        r_strs, r_fixed = hook_runs[0]
        show_cmd, wait_mode, run_opts = struct.unpack_from("<IBH", r_fixed, 16)
        require(
            r_strs[1] == HOOK_RUN_PARAMS
            and r_strs[10] == HOOK_RUN_CHECK
            and show_cmd == SW_SHOWNORMAL
            and wait_mode == RW_NO_WAIT
            and run_opts == 0x0000,
            f"unexpected [Run] entry configuration: params={r_strs[1]!r} check={r_strs[10]!r} "
            f"show={show_cmd} wait={wait_mode} opts=0x{run_opts:04x}",
        )

        # 4. Verify prepended [UninstallRun] entry
        require(bool(parsed.uninstall_run_entries), "missing [UninstallRun] entries")
        u_strs, u_fixed = parsed.uninstall_run_entries[0]
        u_show, u_wait, u_opts = struct.unpack_from("<IBH", u_fixed, 16)
        require(
            u_strs[0] == HOOK_UNINSTALL_NAME
            and u_strs[1] == HOOK_UNINSTALL_PARAMS
            and u_show == SW_HIDE
            and u_wait == RW_WAIT_UNTIL_TERMINATED
            and u_opts == 0x0000,
            f"unexpected [UninstallRun][0] entry: {u_strs[0]!r} {u_strs[1]!r}",
        )

    return {
        "total_size": file_size,
        "file_entries": parsed.counts[8],
        "file_locations": num_locs,
        "run_entries": parsed.counts[15],
        "uninstall_run_entries": parsed.counts[16],
        "hook_compressed_size": comp_sz,
        "hook_original_size": orig_sz,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, help="path to official Doubao IME Inno Setup installer")
    parser.add_argument("--hook", type=Path, required=True, help="path to DoubaoTableHook.exe")
    parser.add_argument("--output", type=Path, help="path to write the bundled installer")
    parser.add_argument("--verify-only", type=Path, help="verify an existing bundled installer without writing")
    args = parser.parse_args()

    try:
        if args.verify_only:
            stats = verify_embedded_installer(args.verify_only, args.hook)
            print(
                f"OK {args.verify_only}: Inno Setup 6.7.0 verified "
                f"(size={stats['total_size']}, files={stats['file_entries']}, "
                f"locs={stats['file_locations']}, run={stats['run_entries']}, "
                f"uninstall_run={stats['uninstall_run_entries']}, "
                f"hook={stats['hook_original_size']} -> {stats['hook_compressed_size']} bytes LZMA1)"
            )
            return 0

        if not args.base or not args.output:
            parser.error("--base and --output are required unless --verify-only is specified")

        embed_installer(args.base, args.hook, args.output)
        stats = verify_embedded_installer(args.output, args.hook)
        print(
            f"OK {args.output}: embedded {args.hook.name} into {args.base.name} "
            f"(size={stats['total_size']}, files={stats['file_entries']}, "
            f"locs={stats['file_locations']}, run={stats['run_entries']}, "
            f"uninstall_run={stats['uninstall_run_entries']}, "
            f"hook={stats['hook_original_size']} -> {stats['hook_compressed_size']} bytes LZMA1)"
        )
        return 0
    except (EmbedError, OSError, struct.error, lzma.LZMAError, UnicodeError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
