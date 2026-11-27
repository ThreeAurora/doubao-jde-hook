# -*- coding: utf-8 -*-
"""Would indexing simple-he words by full pinyin dilute the candidates?"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from pathlib import Path

from pypinyin import Style, lazy_pinyin


MAIN = Path(r"C:\Users\Administrator\Documents\[ 小鹤自改 ]\简单鹤V9.3.0.txt")


def main():
    words: list[str] = []
    codes: dict[str, set[str]] = defaultdict(set)
    for line in MAIN.open(encoding="utf-8"):
        parts = line.rstrip("\r\n").split("\t")
        if len(parts) != 2:
            continue
        word, code = parts
        if not word or not re.fullmatch(r"[\u4e00-\u9fff]+", word):
            continue
        if not re.fullmatch(r"[a-z]+", code):
            continue
        words.append(word)
        codes[word].add(code)

    unique = sorted(set(words))
    print(f"simple-he words: {len(words)}, unique: {len(unique)}")

    buckets: dict[str, list[str]] = defaultdict(list)
    missing = 0
    for word in unique:
        try:
            syllables = lazy_pinyin(word, style=Style.NORMAL, errors="ignore")
        except Exception:
            missing += 1
            continue
        if len(syllables) != len(word):
            missing += 1
            continue
        buckets["".join(syllables)].append(word)

    sizes = Counter(len(v) for v in buckets.values())
    total_keys = len(buckets)
    print(f"pinyin keys: {total_keys}, unmappable: {missing}")
    print("words-per-key distribution (top):",
          sorted(sizes.items())[:12])
    over9 = sum(1 for v in buckets.values() if len(v) > 9)
    over20 = sum(1 for v in buckets.values() if len(v) > 20)
    print(f"keys with >9 words: {over9}, >20 words: {over20}")
    worst = sorted(buckets.items(), key=lambda kv: -len(kv[1]))[:5]
    for key, group in worst:
        print(f"  {key}: {len(group)} -> {group[:8]}")

    # Two-character words: does the 4-key code equal pinyin1+pinyin2?
    two = [w for w in unique if len(w) == 2]
    agree = disagree = 0
    examples = []
    for word in two:
        four = [c for c in codes[word] if len(c) == 4]
        if not four:
            continue
        try:
            syl = lazy_pinyin(word, style=Style.NORMAL)
        except Exception:
            continue
        if len(syl) != 2:
            continue
        agree += 1
        if disagree < 3:
            examples.append((word, four[0], syl))
    print(f"two-char words with 4-key code: {agree}")
    for e in examples:
        print("  sample", e)


if __name__ == "__main__":
    main()
