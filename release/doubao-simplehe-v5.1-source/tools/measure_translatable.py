# -*- coding: utf-8 -*-
"""How much of the simple-he table can be expressed as pinyin keys?

A code is 'translatable' when the word's pinyin, spelled with 小鹤 keys, is a
prefix of the code (the rest being 辅助码).
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from pathlib import Path

from pypinyin import Style, lazy_pinyin

import importlib.util


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "bp", ROOT / "tools" / "build_shuangpin_from_corpus.py"
)

MAIN = Path(r"C:\Users\Administrator\Documents\[ 小鹤自改 ]\简单鹤V9.3.0.txt")
TABLE = ROOT / "src" / "shuangpin_table.h"
CJK = re.compile(r"[\u4e00-\u9fff]+")


def load_syllable_to_key() -> dict[str, str]:
    text = TABLE.read_text(encoding="utf-8")
    pairs = re.findall(r'\{"([a-z]{2})", "([a-z]+)"\}', text)
    return {syllable: key for key, syllable in pairs}


def spell(word: str, s2k: dict[str, str]) -> tuple[str, str, str] | None:
    try:
        syllables = lazy_pinyin(word, style=Style.NORMAL, errors="ignore")
    except Exception:
        return None
    if len(syllables) != len(word):
        return None
    keys = []
    for syllable in syllables:
        key = s2k.get(syllable)
        if not key:
            return None
        keys.append(key)
    full = "".join(keys)
    initials = "".join(k[0] for k in keys)
    # 4+ char words are abbreviated to first+second+third+last initial.
    if len(keys) >= 4:
        abbrev = keys[0][0] + keys[1][0] + keys[2][0] + keys[-1][0]
    else:
        abbrev = initials
    return full, initials, abbrev


def main():
    s2k = load_syllable_to_key()
    print(f"syllable table: {len(s2k)} entries")

    per_word: dict[str, set[str]] = defaultdict(set)
    for line in MAIN.open(encoding="utf-8"):
        parts = line.rstrip("\r\n").split("\t")
        if len(parts) != 2:
            continue
        word, code = parts
        if not CJK.fullmatch(word):
            continue
        if not re.fullmatch(r"[a-z]+", code):
            continue
        per_word[word].add(code)

    total = len(per_word)
    full_hit = init_hit = abbrev_hit = neither = untranslatable = 0
    misses: list[tuple[str, list[str]]] = []
    for word, codes in per_word.items():
        spelled = spell(word, s2k)
        if spelled is None:
            untranslatable += 1
            continue
        full, initials, abbrev = spelled
        if any(c.startswith(full) for c in codes):
            full_hit += 1
        elif any(c.startswith(initials) for c in codes):
            init_hit += 1
        elif any(c.startswith(abbrev) for c in codes):
            abbrev_hit += 1
        else:
            neither += 1
            if len(misses) < 12:
                misses.append((word, sorted(codes)))

    print(f"words: {total}")
    print(f"  matched by full pinyin : {full_hit} ({full_hit * 100 // total}%)")
    print(f"  matched by initials    : {init_hit} ({init_hit * 100 // total}%)")
    print(f"  matched by 4-char abbr : {abbrev_hit} ({abbrev_hit * 100 // total}%)")
    print(f"  neither (shape-only?)  : {neither} ({neither * 100 // total}%)")
    print(f"  no pinyin at all       : {untranslatable}")
    for word, codes in misses:
        print(f"    miss {word}: {codes}")


if __name__ == "__main__":
    main()
