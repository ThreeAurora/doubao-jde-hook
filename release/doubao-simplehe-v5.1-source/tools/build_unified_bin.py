# -*- coding: utf-8 -*-
"""Pack data/base_index.tsv into a compact binary index for the service hook.

Layout (little endian):
  header 40 bytes: magic DBIX, version, counts, offsets
  base table 16 bytes per base: base_off u32, base_len u16, pad u16,
                                entry_start u32, entry_count u32
  entry table 24 bytes per entry:
      word_off u32, word_bytes u16, char_len u16,
      source u8, flags u8, aux_mask u32,
      simplehe_off u32, simplehe_len u16, reserved u16, reserved2 u16
  string pool: UTF-8
"""

from __future__ import annotations

import struct
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
SRC = DATA / "base_index.tsv"
OUT = DATA / "unified.bin"

SOURCE = {"simple": 0, "both": 1, "doubao": 2}


def aux_mask(text: str) -> int:
    mask = 0
    for c in text:
        if "a" <= c <= "z":
            mask |= 1 << (ord(c) - ord("a"))
    return mask


def main():
    rows = []
    with SRC.open(encoding="utf-8") as f:
        next(f, None)
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 6:
                continue
            base, word, source, aux, simple, rank = parts[:6]
            if not base or not word:
                continue
            rows.append((base, SOURCE.get(source, 1), int(rank), word, aux, simple))
    rows.sort(key=lambda r: (r[0], r[1], r[2], r[3]))

    pool = bytearray()
    pool_offsets: dict[str, int] = {}

    def add_string(text: str) -> tuple[int, int]:
        if not text:
            return 0, 0
        off = pool_offsets.get(text)
        if off is None:
            off = len(pool)
            pool_offsets[text] = off
            pool.extend(text.encode("utf-8"))
        return off, len(text.encode("utf-8"))

    entries = []
    bases = []
    i = 0
    while i < len(rows):
        base = rows[i][0]
        start = len(entries)
        j = i
        while j < len(rows) and rows[j][0] == base:
            _, source, rank, word, aux, simple = rows[j]
            word_off, word_bytes = add_string(word)
            simple_off, simple_bytes = add_string(simple)
            entries.append(
                (
                    word_off,
                    word_bytes,
                    len(word),
                    source,
                    0,
                    aux_mask(aux),
                    simple_off,
                    simple_bytes,
                    0,
                    rank,
                    0,
                    0,
                )
            )
            j += 1
        base_off, base_bytes = add_string(base)
        bases.append((base_off, base_bytes, 0, start, len(entries) - start))
        i = j

    header_size = 40
    base_off = header_size
    entry_off = base_off + len(bases) * 16
    pool_off = entry_off + len(entries) * 32
    total = pool_off + len(pool)

    with OUT.open("wb") as f:
        f.write(b"DBIX")
        f.write(
            struct.pack(
                "<IIIIIIII",
                1,
                len(bases),
                len(entries),
                len(pool),
                base_off,
                entry_off,
                pool_off,
                0,
            )
        )
        f.write(struct.pack("<I", 0))
        for base_off_v, base_len, pad, start, count in bases:
            f.write(struct.pack("<IHHII", base_off_v, base_len, pad, start, count))
        for entry in entries:
            f.write(struct.pack("<IHHBBIIHHIIH", *entry))
        f.write(pool)

    print(f"bases={len(bases)} entries={len(entries)} pool={len(pool)} total={total}")
    print(f"output={OUT}")


if __name__ == "__main__":
    main()
