# -*- coding: utf-8 -*-
"""Build the unified simple-he / Doubao word index.

Outputs (data/):
  aux1.tsv        char -> deduplicated first auxiliary letters
  unified.tsv     word-level simple-he codes, full double-pinyin, jianju codes, aux letters
  base_index.tsv  base code -> word (base codes include simple-he code, full double-pinyin, jianju)
  stats.txt       counts and sample lookups

This is an offline build tool; the hook reads the generated index later.
"""

from __future__ import annotations

import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

from pypinyin import Style, lazy_pinyin, pinyin


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data"
MAIN = Path(r"C:\Users\Administrator\Documents\[ 小鹤自改 ]\简单鹤V9.3.0.txt")
AUX = Path(r"C:\Users\Administrator\Documents\[ 小鹤自改 ]\简单鹤V9.3.0电脑手心辅助码.txt")
DOUBAO_WORDS = Path(
    r"E:\CCSpace\projects\2026\09\豆包五笔词表逆向\scripts\pinyin_word2off.json"
)

CHINESE = re.compile(r"[\u4e00-\u9fff]+")
PLACEHOLDERS = set("①②③④⑤⑥⑦⑧⑨⑩")


def is_word(text: str) -> bool:
    return bool(text) and CHINESE.fullmatch(text) is not None and not any(
        c in PLACEHOLDERS for c in text
    )


def load_main():
    word_codes: dict[str, set[str]] = defaultdict(set)
    char_prefixes: dict[str, Counter[str]] = defaultdict(Counter)
    word_rank: dict[str, int] = {}
    for line_no, line in enumerate(MAIN.open(encoding="utf-8"), 1):
        parts = line.rstrip("\r\n").split("\t")
        if len(parts) != 2:
            continue
        word, code = parts
        if not is_word(word) or not re.fullmatch(r"[a-z]+", code):
            continue
        word_codes[word].add(code)
        word_rank.setdefault(word, line_no)
        if len(word) == 1 and len(code) >= 2:
            char_prefixes[word][code[:2]] += 1
    return word_codes, char_prefixes, word_rank


def load_aux():
    aux: dict[str, set[str]] = defaultdict(set)
    for line in AUX.open(encoding="utf-8-sig"):
        parts = line.rstrip("\r\n").split("\t")
        if len(parts) != 2 or len(parts[0]) != 1:
            continue
        char, code = parts
        code = code.strip().lower()
        if code and re.fullmatch(r"[a-z]+", code):
            aux[char].add(code[0])
    return aux


def build_syllable_map(char_prefixes: dict[str, Counter[str]]):
    """Map each pinyin syllable to its most common two-key 小鹤 spelling."""
    counts: dict[str, Counter[str]] = defaultdict(Counter)
    for char, prefixes in char_prefixes.items():
        try:
            readings = [
                x[0].lower()
                for x in pinyin(char, heteronym=True, style=Style.NORMAL)
                if x
            ]
        except Exception:
            continue
        for reading in readings:
            for prefix, amount in prefixes.items():
                counts[reading][prefix] += amount
    result = {}
    for syllable, counter in counts.items():
        prefix, _ = counter.most_common(1)[0]
        if len(prefix) == 2:
            result[syllable] = prefix
    return result


def word_codes(word: str, syllable_map: dict[str, str]):
    """Return default full double-pinyin and first-key-per-char codes."""
    try:
        syllables = lazy_pinyin(word, style=Style.NORMAL, errors="ignore")
    except Exception:
        return set(), set()
    if len(syllables) != len(word):
        return set(), set()
    codes = []
    for syllable in syllables:
        code = syllable_map.get(syllable.lower())
        if not code:
            return set(), set()
        codes.append(code)
    full = "".join(codes)
    jianju = "".join(code[0] for code in codes)
    return {full}, {jianju}


def write_tsv(path: Path, header: list[str], rows):
    with path.open("w", encoding="utf-8", newline="\n") as f:
        f.write("\t".join(header) + "\n")
        for row in rows:
            f.write("\t".join(str(x) for x in row) + "\n")


def lookup(base_index_path: Path, base: str, aux: str | None = None):
    rows = []
    with base_index_path.open(encoding="utf-8") as f:
        next(f, None)
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 5 or parts[0] != base:
                continue
            if aux and aux not in parts[3]:
                continue
            rows.append((parts[1], parts[2], parts[3], parts[4]))
    return rows


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    word_codes_simple, char_prefixes, word_rank = load_main()
    aux = load_aux()
    syllable_map = build_syllable_map(char_prefixes)

    doubao = set(json.loads(DOUBAO_WORDS.read_text(encoding="utf-8")).keys())
    doubao = {w for w in doubao if is_word(w)}
    all_words = sorted(set(word_codes_simple) | doubao)

    aux_rows = []
    for char in sorted(aux):
        aux_rows.append((char, "".join(sorted(aux[char]))))
    write_tsv(OUT / "aux1.tsv", ["char", "first_letters"], aux_rows)

    unified_rows = []
    base_rows = []
    missing_full = 0
    for index, word in enumerate(all_words, 1):
        simple = word_codes_simple.get(word, set())
        full, jianju = word_codes(word, syllable_map)
        if not full:
            missing_full += 1
        letters = set()
        for char in word:
            letters |= aux.get(char, set())
        source = "both" if word in word_codes_simple and word in doubao else (
            "simple" if word in word_codes_simple else "doubao"
        )
        simple_text = ",".join(sorted(simple))
        full_text = ",".join(sorted(full))
        jianju_text = ",".join(sorted(jianju))
        letters_text = "".join(sorted(letters))
        rank = word_rank.get(word, 1000000 + index)
        unified_rows.append(
            (word, source, simple_text, full_text, jianju_text, letters_text, rank)
        )

        bases = set(simple) | set(full) | set(jianju)
        for base in sorted(bases):
            base_rows.append((base, word, source, letters_text, simple_text, rank))

        if index % 100000 == 0:
            print(f"processed {index}/{len(all_words)}", file=sys.stderr)

    write_tsv(
        OUT / "unified.tsv",
        [
            "word",
            "source",
            "simplehe_codes",
            "full_codes",
            "jianju_codes",
            "aux_letters",
            "rank",
        ],
        unified_rows,
    )
    write_tsv(
        OUT / "base_index.tsv",
        ["base", "word", "source", "aux_letters", "simplehe_codes", "rank"],
        base_rows,
    )

    samples = []
    for base, aux_letter in [
        ("uiui", "c"),
        ("uiuizi", "t"),
        ("uiuizi", "b"),
        ("uiuizi", "a"),
        ("vuum", None),
        ("ijhyy", None),
    ]:
        rows = lookup(OUT / "base_index.tsv", base, aux_letter)
        samples.append(f"{base} aux={aux_letter}: {rows[:20]}")

    stats = [
        f"simple words: {len(word_codes_simple)}",
        f"doubao words: {len(doubao)}",
        f"all words: {len(all_words)}",
        f"missing full double-pinyin: {missing_full}",
        f"syllables mapped: {len(syllable_map)}",
        f"aux chars: {len(aux)}",
        f"base rows: {len(base_rows)}",
        "",
        *samples,
    ]
    (OUT / "stats.txt").write_text("\n".join(stats) + "\n", encoding="utf-8")
    print("\n".join(stats))


if __name__ == "__main__":
    main()
