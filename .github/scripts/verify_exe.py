#!/usr/bin/env python3
"""Check the single-file Windows x64 distribution."""

import argparse
from dataclasses import dataclass
from pathlib import Path
import struct
import sys
import xml.etree.ElementTree as ET
import zlib


RT_ICON = 3
RT_RCDATA = 10
RT_GROUP_ICON = 14
RT_MANIFEST = 24
DATA_DIR = Path(__file__).resolve().parents[2] / "data"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PNG_BIT_DEPTHS = {
    0: (1, 2, 4, 8, 16),
    2: (8, 16),
    3: (1, 2, 4, 8),
    4: (8, 16),
    6: (8, 16),
}
PNG_CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
ADAM7_PASSES = ((0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4),
                (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2))


class VerificationError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise VerificationError(message)


@dataclass(frozen=True)
class Section:
    virtual_size: int
    rva: int
    raw_size: int
    file_offset: int
    characteristics: int

    def contains(self, rva, size):
        end = self.rva + min(self.virtual_size or self.raw_size, self.raw_size)
        return self.rva <= rva and rva + size <= end


class PEImage:
    def __init__(self, data, *, dll=False):
        self.data = data
        require(len(data) >= 64 and data[:2] == b"MZ", "missing or truncated DOS header")
        pe_offset, = struct.unpack_from("<I", data, 0x3C)
        require(64 <= pe_offset <= len(data) - 24, "invalid PE header offset")
        require(data[pe_offset:pe_offset + 4] == b"PE\0\0", "missing PE signature")
        machine, count, _, _, _, optional_size, flags = struct.unpack_from(
            "<HHIIIHH", data, pe_offset + 4
        )
        require(machine == 0x8664, f"expected x64 machine, found 0x{machine:04x}")
        require(flags & 0x0002, "missing IMAGE_FILE_EXECUTABLE_IMAGE flag")
        require(bool(flags & 0x2000) == dll, "incorrect IMAGE_FILE_DLL flag")
        require(1 <= count <= 96, f"invalid PE section count {count}")

        optional = pe_offset + 24
        sections = optional + optional_size
        require(optional_size >= 112 and sections + count * 40 <= len(data),
                "truncated PE32+ optional header or section table")
        magic, = struct.unpack_from("<H", data, optional)
        require(magic == 0x20B, f"expected PE32+ magic, found 0x{magic:04x}")
        self.subsystem, = struct.unpack_from("<H", data, optional + 68)
        image_size, headers_size = struct.unpack_from("<II", data, optional + 56)
        require(sections + count * 40 <= headers_size <= min(len(data), image_size),
                "invalid PE SizeOfHeaders or SizeOfImage")
        directory_count, = struct.unpack_from("<I", data, optional + 108)
        require(directory_count <= (optional_size - 112) // 8,
                "PE data directories exceed the optional header")
        self.resource_directory = (0, 0)
        if directory_count > 2:
            self.resource_directory = struct.unpack_from("<II", data, optional + 112 + 2 * 8)

        self.sections = []
        for index in range(count):
            start = sections + index * 40
            virtual_size, rva, raw_size, file_offset = struct.unpack_from("<4I", data, start + 8)
            characteristics, = struct.unpack_from("<I", data, start + 36)
            require(headers_size <= rva and rva + max(virtual_size, raw_size) <= image_size,
                    f"section {index + 1} exceeds PE image bounds")
            require(not raw_size or headers_size <= file_offset <= len(data) - raw_size,
                    f"section {index + 1} exceeds PE file bounds")
            self.sections.append(Section(virtual_size, rva, raw_size, file_offset, characteristics))

        entry_rva, = struct.unpack_from("<I", data, optional + 16)
        if entry_rva or not dll:
            require(any(section.characteristics & 0x20000000 and section.contains(entry_rva, 1)
                        for section in self.sections), "entry point is outside executable section data")

    def read_rva(self, rva, size):
        for section in self.sections:
            if section.contains(rva, size):
                offset = section.file_offset + (rva - section.rva)
                return self.data[offset:offset + size]
        raise VerificationError(f"RVA 0x{rva:x} (size {size}) is outside PE section data")

    def resources(self):
        rva, size = self.resource_directory
        require(rva and size >= 16, "missing PE resource directory")
        directory = self.read_rva(rva, size)

        def entries(offset, *, subdirectories):
            require(offset + 16 <= size, "truncated resource directory header")
            named, numeric = struct.unpack_from("<HH", directory, offset + 12)
            count = named + numeric
            require(count and offset + 16 + count * 8 <= size,
                    "empty or truncated resource directory table")
            seen = set()
            for index in range(count):
                key, target = struct.unpack_from("<II", directory, offset + 16 + index * 8)
                if index < named:
                    name_offset = key & 0x7FFFFFFF
                    require(key & 0x80000000 and name_offset + 2 <= size,
                            "invalid resource name offset")
                    length, = struct.unpack_from("<H", directory, name_offset)
                    start = name_offset + 2
                    end = start + length * 2
                    require(start < end <= size, "invalid resource name length")
                    key = directory[start:end].decode("utf-16-le")
                else:
                    require(key <= 0xFFFF, "invalid numeric resource ID")
                require(key not in seen, f"duplicate resource directory key {key!r}")
                require(bool(target & 0x80000000) == subdirectories,
                        f"unexpected resource directory depth at {key!r}")
                seen.add(key)
                yield key, target & 0x7FFFFFFF

        resources = {}
        for resource_type, names in entries(0, subdirectories=True):
            resources[resource_type] = by_name = {}
            for name, languages in entries(names, subdirectories=True):
                by_name[name] = by_language = {}
                for language, leaf in entries(languages, subdirectories=False):
                    require(isinstance(language, int), "resource language must be a numeric ID")
                    require(leaf + 16 <= size, "truncated resource data entry")
                    data_rva, data_size, _, reserved = struct.unpack_from("<4I", directory, leaf)
                    require(data_rva and data_size and reserved == 0, "invalid resource data entry")
                    by_language[language] = self.read_rva(data_rva, data_size)
        return resources


def verify_png(image, width, height):
    offset = len(PNG_SIGNATURE)
    require(image[offset:offset + 8] == b"\0\0\0\rIHDR" and len(image) >= offset + 25,
            "missing PNG IHDR")
    png_width, png_height, depth, color, compression, filtering, interlace = struct.unpack_from(
        ">IIBBBBB", image, offset + 8
    )
    require((png_width, png_height) == (width, height), "PNG dimensions differ from icon group")
    require(depth in PNG_BIT_DEPTHS.get(color, ()) and compression == filtering == 0
            and interlace in (0, 1), "invalid PNG IHDR fields")

    compressed = bytearray()
    previous = None
    palette = False
    found_idat = False
    while True:
        require(offset + 12 <= len(image), "truncated PNG chunk or missing IEND")
        length, kind = struct.unpack_from(">I4s", image, offset)
        end = offset + 8 + length
        require(end + 4 <= len(image), f"truncated PNG {kind!r} chunk")
        crc, = struct.unpack_from(">I", image, end)
        require(zlib.crc32(image[offset + 4:end]) == crc, f"invalid PNG {kind!r} CRC")
        if kind == b"IHDR":
            require(previous is None, "duplicate PNG IHDR")
        elif kind == b"PLTE":
            max_colors = 1 << depth if color == 3 else 256
            require(not palette and not found_idat and color not in (0, 4)
                    and 0 < length <= 3 * max_colors and length % 3 == 0, "invalid PNG palette")
            palette = True
        elif kind == b"IDAT":
            require(not found_idat or previous == b"IDAT", "non-consecutive PNG IDAT chunks")
            require(color != 3 or palette, "indexed PNG is missing its palette")
            found_idat = True
            compressed.extend(image[offset + 8:end])
        elif kind == b"IEND":
            require(length == 0 and end + 4 == len(image) and compressed, "invalid PNG IEND or IDAT")
            break
        else:
            require(kind[0] & 0x20, f"unknown critical PNG chunk {kind!r}")
        previous = kind
        offset = end + 4

    rows = []
    for x, y, dx, dy in ADAM7_PASSES if interlace else ((0, 0, 1, 1),):
        columns = (width - x + dx - 1) // dx
        if columns > 0:
            row_bytes = 1 + (columns * depth * PNG_CHANNELS[color] + 7) // 8
            rows.extend([row_bytes] * ((height - y + dy - 1) // dy))
    expected = sum(rows)
    decoder = zlib.decompressobj()
    pixels = decoder.decompress(compressed, expected + 1)
    require(len(pixels) == expected and decoder.eof and not decoder.unused_data,
            "invalid PNG image data length")
    offset = 0
    for row_bytes in rows:
        require(pixels[offset] <= 4, "invalid PNG scanline filter")
        offset += row_bytes


def verify_dib(image, width, height):
    require(len(image) >= 40, "truncated icon bitmap header")
    header, dib_width, dib_height, planes, depth, compression, _, _, _, colors, _ = (
        struct.unpack_from("<IiiHHIIiiII", image)
    )
    require(header in (40, 108, 124) and header <= len(image), "invalid icon bitmap header size")
    require((dib_width, dib_height) == (width, 2 * height), "bitmap dimensions differ from icon group")
    require(planes == 1 and depth in (1, 4, 8, 16, 24, 32), "invalid icon bitmap planes or depth")
    require(compression == 0 or (compression == 3 and depth in (16, 32)),
            "unsupported icon bitmap compression")
    if depth <= 8:
        require(colors <= 1 << depth, "invalid icon bitmap palette size")
        colors = colors or (1 << depth)
    masks = 12 if compression == 3 and header == 40 else 0
    xor_bytes = ((width * depth + 31) // 32) * 4 * height
    and_bytes = ((width + 31) // 32) * 4 * height
    require(len(image) >= header + masks + colors * 4 + xor_bytes + and_bytes,
            "truncated icon bitmap pixels or mask")


def verify_icons(resources):
    groups = resources.get(RT_GROUP_ICON, {})
    icons = resources.get(RT_ICON, {})
    require(groups and icons, "missing RT_GROUP_ICON or RT_ICON resources")
    image_count = 0
    for group_id, languages in groups.items():
        for language, group in languages.items():
            require(len(group) >= 6, f"truncated icon group {group_id}")
            reserved, kind, count = struct.unpack_from("<HHH", group)
            require(reserved == 0 and kind == 1 and count > 0 and len(group) == 6 + count * 14,
                    f"invalid icon group {group_id} header or length")
            for index in range(count):
                width, height, _, reserved, _, _, size, icon_id = struct.unpack_from(
                    "<BBBBHHIH", group, 6 + index * 14
                )
                image = icons.get(icon_id, {}).get(language)
                require(reserved == 0 and image and len(image) == size,
                        f"icon group {group_id} has an invalid RT_ICON reference to ID {icon_id}")
                try:
                    verify_image = verify_png if image.startswith(PNG_SIGNATURE) else verify_dib
                    verify_image(image, width or 256, height or 256)
                except (VerificationError, zlib.error) as error:
                    raise VerificationError(f"RT_ICON ID {icon_id}: {error}") from error
                image_count += 1
    return image_count


def verify_manifest(manifest):
    try:
        root = ET.fromstring(manifest)
    except (ET.ParseError, LookupError, ValueError) as error:
        raise VerificationError(f"invalid manifest XML: {error}") from error
    require(root.tag == "{urn:schemas-microsoft-com:asm.v1}assembly"
            and root.get("manifestVersion") == "1.0", "invalid manifest assembly element")
    levels = root.findall("v3:trustInfo/v3:security/v3:requestedPrivileges/v3:requestedExecutionLevel",
                          {"v3": "urn:schemas-microsoft-com:asm.v3"})
    require(len(levels) == 1 and levels[0].get("level") == "highestAvailable",
            "manifest must set trustInfo requestedExecutionLevel to highestAvailable")


def verify_exe(path):
    image = PEImage(path.read_bytes())
    require(image.subsystem == 2, f"expected Windows GUI subsystem, found {image.subsystem}")
    resources = image.resources()
    icon_count = verify_icons(resources)

    manifests = resources.get(RT_MANIFEST, {}).get(1, {})
    require(manifests, "missing RT_MANIFEST ID 1")
    for manifest in manifests.values():
        verify_manifest(manifest)

    rcdata = resources.get(RT_RCDATA, {})
    dlls = rcdata.get(101, {})
    require(dlls, "missing embedded DLL in RT_RCDATA ID 101")
    for language, dll in dlls.items():
        try:
            PEImage(dll, dll=True)
        except VerificationError as error:
            raise VerificationError(f"RT_RCDATA ID 101 (language {language:#06x}): {error}") from error

    for resource_id, filename in ((102, "code_table.txt"), (104, "aux1.tsv")):
        tables = rcdata.get(resource_id, {})
        require(tables, f"missing embedded {filename} in RT_RCDATA ID {resource_id}")
        expected = (DATA_DIR / filename).read_bytes()
        for language, table in tables.items():
            require(table and table == expected, f"RT_RCDATA ID {resource_id} "
                    f"(language {language:#06x}) must be nonempty and match data/{filename}")

    extra_dlls = sorted(str(entry.relative_to(path.parent)) for entry in path.parent.rglob("*")
                        if entry.name.lower().endswith(".dll")
                        and (entry.is_file() or entry.is_symlink()))
    require(not extra_dlls, f"unexpected DLLs in output directory: {', '.join(extra_dlls)}")
    return icon_count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path, help="path to DoubaoTableHook.exe")
    args = parser.parse_args()
    try:
        icon_count = verify_exe(args.exe)
    except (VerificationError, OSError, UnicodeError, struct.error) as error:
        print(f"FAIL {args.exe}: {error}", file=sys.stderr)
        return 1
    print(f"OK {args.exe}: PE32+ x64 GUI, {icon_count} icon image(s), UAC highestAvailable, "
          "PE32+ x64 DLL (RCDATA 101), matching code_table.txt (102) and aux1.tsv (104), "
          "no loose DLLs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
