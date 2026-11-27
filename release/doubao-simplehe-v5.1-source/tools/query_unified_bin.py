# -*- coding: utf-8 -*-
"""Read data/unified.bin and print lookup results (format check)."""

from __future__ import annotations

import struct
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / "data" / "unified.bin"


def load():
    data = PATH.read_bytes()
    if data[:4] != b"DBIX":
        raise SystemExit("bad magic")
    (
        version,
        base_count,
        entry_count,
        pool_size,
        base_off,
        entry_off,
        pool_off,
        reserved,
    ) = struct.unpack_from("<IIIIIIII", data, 4)
    return data, base_count, entry_count, base_off, entry_off, pool_off


def read_string(data, pool_off, off, size):
    return data[pool_off + off : pool_off + off + size].decode("utf-8")


def lookup(base: str, aux: str | None = None):
    data, base_count, entry_count, base_off, entry_off, pool_off = load()
    target = base.encode("utf-8")
    lo, hi = 0, base_count
    found = None
    while lo < hi:
        mid = (lo + hi) // 2
        o = base_off + mid * 16
        b_off, b_len, pad, start, count = struct.unpack_from("<IHHII", data, o)
        text = read_string(data, pool_off, b_off, b_len)
        if text < base:
            lo = mid + 1
        elif text > base:
            hi = mid
        else:
            found = (start, count)
            break
    if not found:
        return []
    start, count = found
    out = []
    for i in range(start, start + count):
        o = entry_off + i * 32
        (
            word_off,
            word_bytes,
            char_len,
            source,
            flags,
            mask,
            simple_off,
            simple_bytes,
            r1,
            rank,
            r2,
            r3,
        ) = struct.unpack_from("<IHHBBIIHHIIH", data, o)
        word = read_string(data, pool_off, word_off, word_bytes)
        simple = read_string(data, pool_off, simple_off, simple_bytes)
        letters = "".join(chr(ord("a") + b) for b in range(26) if mask & (1 << b))
        if aux and aux not in letters:
            continue
        out.append((word, source, letters, simple, char_len, rank))
    return out


def main():
    for base, aux in [
        ("uiui", "c"),
        ("uiui", None),
        ("uiuizi", "t"),
        ("uiuizi", "b"),
        ("uiuizi", "a"),
        ("uiuizi", None),
        ("vuum", None),
        ("ijhyy", None),
    ]:
        rows = lookup(base, aux)
        print(f"{base} aux={aux}: {rows[:20]} (n={len(rows)})")


if __name__ == "__main__":
    main()
