# -*- coding: utf-8 -*-
"""Compare collision pressure: simple-he code vs pure full-pinyin key."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from pathlib import Path

from pypinyin import Style, lazy_pinyin


MAIN = Path(r"C:\Users\Administrator\Documents\[ 小鹤自改 ]\简单鹤V9.3.0.txt")


def bucket(word: str) -> str:
    n = len(word)
    return "1" if n == 1 else ("2" if n == 2 else ("3" if n == 3 else "4+"))


def stats(groups: dict[str, list[str]]) -> str:
    sizes = [len(v) for v in groups.values()]
    total = sum(sizes)
    if not total:
        return "n/a"
    over9 = sum(1 for s in sizes if s > 9)
    words_in_big = sum(s for s in sizes if s > 9)
    unique = sum(1 for s in sizes if s == 1)
    return (f"keys={len(groups)} words={total} unique_keys={unique} "
            f"({unique * 100 // len(groups)}%) keys>9={over9} "
            f"words_in_keys>9={words_in_big} ({words_in_big * 100 // total}%)")


def main():
    code_to_words: dict[str, set[str]] = defaultdict(set)
    word_codes: dict[str, set[str]] = defaultdict(set)
    for line in MAIN.open(encoding="utf-8"):
        parts = line.rstrip("\r\n").split("\t")
        if len(parts) != 2:
            continue
        word, code = parts
        if not re.fullmatch(r"[\u4e00-\u9fff]+", word):
            continue
        if not re.fullmatch(r"[a-z]+", code):
            continue
        code_to_words[code].add(word)
        word_codes[word].add(code)

    print("=== simple-he code collisions (same code -> many words) ===")
    for name in ("1", "2", "3", "4+"):
        groups = {c: sorted(w) for c, w in code_to_words.items()
                  if bucket(next(iter(w))) == name}
        print(f"len {name}: {stats(groups)}")

    print()
    print("=== pure full-pinyin collisions ===")
    pinyin_to_words: dict[str, set[str]] = defaultdict(set)
    failed = 0
    for word in word_codes:
        try:
            syllables = lazy_pinyin(word, style=Style.NORMAL, errors="ignore")
        except Exception:
            failed += 1
            continue
        if len(syllables) != len(word):
            failed += 1
            continue
        pinyin_to_words["".join(syllables)].add(word)
    for name in ("1", "2", "3", "4+"):
        groups = {k: sorted(w) for k, w in pinyin_to_words.items()
                  if bucket(next(iter(w))) == name}
        print(f"len {name}: {stats(groups)}")
    print(f"unmappable words: {failed}")

    print()
    print("=== worst pinyin keys for multi-char words ===")
    multi = {k: v for k, v in pinyin_to_words.items() if len(next(iter(v))) >= 2}
    for key, group in sorted(multi.items(), key=lambda kv: -len(kv[1]))[:8]:
        print(f"  {key}: {len(group)} e.g. {sorted(group)[:6]}")


if __name__ == "__main__":
    main()
