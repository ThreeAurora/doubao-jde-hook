#pragma once

#include <string>
#include <vector>

namespace doubao_table {

struct Decoded {
    // Full double-pinyin expansion, syllables joined by '\''.
    std::string full;
    // First-letter expansion with sh/ch/zh spelled out, joined by '\''.
    std::string initials;
    // True when every key pair resolved to a known syllable.
    bool full_ok = false;
    bool initials_ok = false;
};

// Resolve a two-letter 小鹤 key to its full syllable. Empty when unknown.
std::string SyllableForKey(const std::string& key);

// Decode a raw keystroke sequence into the full and initials interpretations.
Decoded DecodeShuangpin(const std::string& keys);

// Map a single 小鹤 key letter to the initial it stands for (u->sh, i->ch, v->zh).
std::string InitialForLetter(char key);

}  // namespace doubao_table
