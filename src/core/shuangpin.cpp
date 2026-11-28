#include "core/shuangpin.h"

#include "core/shuangpin_table.h"

#include <cstring>

namespace doubao_table::core {
namespace {

bool LookupTable(const char* key, const char** syllable) {
    int low = 0;
    int high = static_cast<int>(kShuangpinTableSize) - 1;
    while (low <= high) {
        const int mid = low + (high - low) / 2;
        const int cmp = std::strcmp(kShuangpinTable[mid].key, key);
        if (cmp == 0) {
            *syllable = kShuangpinTable[mid].syllable;
            return true;
        }
        if (cmp < 0) {
            low = mid + 1;
        } else {
            high = mid - 1;
        }
    }
    return false;
}

void AppendSyllable(std::string& out, std::string_view piece) {
    if (!out.empty()) {
        out.push_back('\'');
    }
    out.append(piece.data(), piece.size());
}

std::string StripSeparators(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (const char c : text) {
        if (c != '\'') {
            out.push_back(c);
        }
    }
    return out;
}

bool LooksLikeLiteralFullPinyin(std::string_view keys) {
    if (keys.size() < 3) {
        return false;
    }
    return (keys[0] == 'z' && keys[1] == 'h') ||
           (keys[0] == 'c' && keys[1] == 'h') ||
           (keys[0] == 's' && keys[1] == 'h');
}

}  // namespace

std::string SyllableForPair(std::string_view pair) {
    if (pair.size() != 2) {
        return {};
    }
    const char key[3] = {pair[0], pair[1], '\0'};
    const char* syllable = nullptr;
    if (!LookupTable(key, &syllable)) {
        return {};
    }
    return syllable;
}

std::string InitialForLetter(char key) {
    switch (key) {
        case 'u': return "sh";
        case 'i': return "ch";
        case 'v': return "zh";
        default: break;
    }
    if (key >= 'a' && key <= 'z') {
        return std::string(1, key);
    }
    return {};
}

ShuangpinDecoded DecodeShuangpin(std::string_view keys) {
    ShuangpinDecoded result;
    if (keys.empty()) {
        return result;
    }

    // 1. Full double-pinyin decoding (pairs + optional trailing initial).
    {
        std::string full;
        bool ok = true;
        std::size_t i = 0;
        for (; i + 1 < keys.size(); i += 2) {
            const std::string syllable = SyllableForPair(keys.substr(i, 2));
            if (syllable.empty()) {
                ok = false;
                break;
            }
            AppendSyllable(full, syllable);
        }
        if (ok && i < keys.size()) {
            const std::string initial = InitialForLetter(keys[i]);
            if (initial.empty()) {
                ok = false;
            } else {
                AppendSyllable(full, initial);
            }
        }
        if (ok && !full.empty()) {
            result.full = std::move(full);
            result.full_ok = true;
        }
    }

    // 2. Per-key initials decoding (abbreviated sentence / 简句).
    {
        std::string initials;
        bool ok = true;
        for (const char key : keys) {
            const std::string initial = InitialForLetter(key);
            if (initial.empty()) {
                ok = false;
                break;
            }
            AppendSyllable(initials, initial);
        }
        if (ok && !initials.empty()) {
            result.initials = std::move(initials);
            result.initials_ok = true;
        }
    }

    return result;
}

PinyinExpansion ExpandForFullPinyin(std::string_view raw_keys,
                                    const AliasEngine& aliases,
                                    bool aux_enabled,
                                    std::size_t aux_base_len) {
    PinyinExpansion out;
    if (raw_keys.empty()) {
        return out;
    }

    // Preserve literal full-pinyin prefixes (zh/ch/sh + vowel, len >= 3).
    if (LooksLikeLiteralFullPinyin(raw_keys)) {
        out.mode = ExpansionMode::Passthrough;
        out.syllables.assign(raw_keys.data(), raw_keys.size());
        out.letters = out.syllables;
        return out;
    }

    // Apply scheme alias mapping before syllable decoding so JDE pairs
    // (xo->xq, qo->qx, cl->cs, zl->zs) resolve consistently.
    const std::string mapped = aliases.MapFullCode(raw_keys);
    const ShuangpinDecoded decoded = DecodeShuangpin(mapped);

    // 1-2 keys: prefer double-pinyin syllable if valid, otherwise initials.
    if (raw_keys.size() <= 2) {
        if (decoded.full_ok) {
            out.mode = ExpansionMode::FullSyllables;
            out.syllables = decoded.full;
            out.letters = StripSeparators(decoded.full);
            return out;
        }
        if (decoded.initials_ok) {
            out.mode = ExpansionMode::InitialsSentence;
            out.syllables = decoded.initials;
            out.letters = StripSeparators(decoded.initials);
            return out;
        }
        return out;
    }

    // 3 keys: keep monotonic full-pinyin prefix when typing a 4-key word (e.g. uiu -> shi'sh),
    // immediately switch to abbreviated sentence when pair 0-1 is invalid (e.g. bzd -> b'z'd).
    if (raw_keys.size() == 3) {
        if (decoded.full_ok) {
            out.mode = ExpansionMode::FullSyllables;
            out.syllables = decoded.full;
            out.letters = StripSeparators(decoded.full);
            return out;
        }
        if (decoded.initials_ok) {
            out.mode = ExpansionMode::InitialsSentence;
            out.syllables = decoded.initials;
            out.letters = StripSeparators(decoded.initials);
            return out;
        }
        return out;
    }

    // 5-key auxiliary-code query (e.g. uiuic = uiui + c): keep full-pinyin expansion
    // when the base 4 keys form valid double-pinyin syllables, so 5-code aux works.
    if (aux_enabled && raw_keys.size() == aux_base_len + 1 && decoded.full_ok) {
        out.mode = ExpansionMode::FullSyllables;
        out.syllables = decoded.full;
        out.letters = StripSeparators(decoded.full);
        return out;
    }

    // Even length >= 4: complete double-pinyin when all pairs are valid (e.g. uiui, ksgeyihz);
    // otherwise automatically switch to full-pinyin abbreviated sentence (e.g. wjyglz -> w'j'y'g'l'z)!
    if ((raw_keys.size() % 2) == 0) {
        if (decoded.full_ok) {
            out.mode = ExpansionMode::FullSyllables;
            out.syllables = decoded.full;
            out.letters = StripSeparators(decoded.full);
            return out;
        }
        if (decoded.initials_ok) {
            out.mode = ExpansionMode::InitialsSentence;
            out.syllables = decoded.initials;
            out.letters = StripSeparators(decoded.initials);
            return out;
        }
        return out;
    }

    // Odd length >= 5 (non-aux, e.g. vyuma, nvuzmla): prefer abbreviated sentence initials!
    if (decoded.initials_ok) {
        out.mode = ExpansionMode::InitialsSentence;
        out.syllables = decoded.initials;
        out.letters = StripSeparators(decoded.initials);
        return out;
    }
    if (decoded.full_ok) {
        out.mode = ExpansionMode::FullSyllables;
        out.syllables = decoded.full;
        out.letters = StripSeparators(decoded.full);
        return out;
    }
    return out;
}

}  // namespace doubao_table::core
