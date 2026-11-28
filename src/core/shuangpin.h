#pragma once

#include "core/alias_rule.h"

#include <cstddef>
#include <string>
#include <string_view>

namespace doubao_table::core {

struct ShuangpinDecoded {
    // Full double-pinyin expansion, syllables joined by '\''.
    std::string full;
    // First-letter abbreviated-sentence expansion (u->sh, i->ch, v->zh), joined by '\''.
    std::string initials;
    bool full_ok = false;
    bool initials_ok = false;
};

enum class ExpansionMode {
    None,
    FullSyllables,     // Valid double-pinyin pairs -> full pinyin (e.g. uiui -> shishi)
    InitialsSentence,  // Abbreviated sentence initials (e.g. wjyglz -> wjyglz, vyuma -> zhyshma)
    Passthrough,       // Input already looks like literal full pinyin (e.g. shi, zhong)
};

struct PinyinExpansion {
    ExpansionMode mode = ExpansionMode::None;
    std::string syllables;  // Joined with '\'' for diagnostics/display
    std::string letters;    // Pure [a-z] letters sent to Doubao's full-pinyin engine
};

// Resolve a two-letter Xiaohe/JDE key to its full syllable (empty if invalid).
std::string SyllableForPair(std::string_view pair);

// Map a single Xiaohe key letter to its initial (u->sh, i->ch, v->zh).
std::string InitialForLetter(char key);

// Decode raw keys into both full-syllable and initials interpretations.
ShuangpinDecoded DecodeShuangpin(std::string_view keys);

// Decide how to translate Xiaohe raw keystrokes for Doubao's Full-Pinyin engine
// so both complete double-pinyin sentences AND full-pinyin abbreviated sentences
// (简句, e.g. wjyglz -> 我举一个例子, vyuma -> 这有什么啊) work seamlessly.
PinyinExpansion ExpandForFullPinyin(std::string_view raw_keys,
                                    const AliasEngine& aliases,
                                    bool aux_enabled = true,
                                    std::size_t aux_base_len = 4);

}  // namespace doubao_table::core
