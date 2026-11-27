# -*- coding: utf-8 -*-
"""Build a full-pinyin word index (DBIX) from unified.tsv."""

from __future__ import annotations

import struct
from pathlib import Path

from pypinyin import Style, pinyin


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "data" / "unified.tsv"
OUT = ROOT / "data" / "full.bin"
SOURCE = {"simple": 0, "both": 1, "doubao": 2}


def main():
    char_cache: dict[str, str] = {}

    def char_pinyin(ch: str) -> str | None:
        if not ("\u4e00" <= ch <= "\u9fff"):
            return None
        cached = char_cache.get(ch)
        if cached is not None:
            return cached
        try:
            values = pinyin(ch, style=Style.NORMAL, heteronym=False, errors="ignore")
            value = values[0][0].lower() if values and values[0] and values[0][0] else None
        except Exception:
            value = None
        char_cache[ch] = value or ""
        return value

    rows = []
    with SRC.open(encoding="utf-8") as f:
        next(f, None)
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 7:
                continue
            word, source, _simple, _full, _jianju, _aux, rank = parts[:7]
            if not word:
                continue
            syllables = []
            valid = True
            for ch in word:
                value = char_pinyin(ch)
                if not value:
                    valid = False
                    break
                syllables.append(value)
            if not valid:
                continue
            base = "".join(syllables)
            if not base or len(base) > 96:
                continue
            rows.append((base, word, SOURCE.get(source, 1), int(rank), len(word)))

    rows.sort(key=lambda r: (r[0], r[2], r[3], r[1]))
    unique = []
    seen = set()
    for row in rows:
        key = (row[0], row[1])
        if key in seen:
            continue
        seen.add(key)
        unique.append(row)
    rows = unique

    pool = bytearray()
    offsets: dict[str, int] = {}

    def add_string(text: str) -> tuple[int, int]:
        if not text:
            return 0, 0
        off = offsets.get(text)
        if off is None:
            off = len(pool)
            offsets[text] = off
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
            _, word, source, rank, char_len = rows[j]
            word_off, word_bytes = add_string(word)
            entries.append((word_off, word_bytes, char_len, source, 0, 0, 0, 0, 0, rank, 0, 0))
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
        f.write(struct.pack("<IIIIIIII", 1, len(bases), len(entries), len(pool),
                            base_off, entry_off, pool_off, 0))
        f.write(struct.pack("<I", 0))
        for item in bases:
            f.write(struct.pack("<IHHII", *item))
        for entry in entries:
            f.write(struct.pack("<IHHBBIIHHIIH", *entry))
        f.write(pool)

    print(f"bases={len(bases)} entries={len(entries)} pool={len(pool)} total={total}")
    print(OUT)


if __name__ == "__main__":
    main()
