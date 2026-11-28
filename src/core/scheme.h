#pragma once

#include <cstddef>
#include <filesystem>
#include <istream>
#include <string>
#include <vector>

namespace doubao_table::core {

// Pairwise phonetic alias rule (inspired by Rime speller algebra):
// when the first letter of a syllable pair is `first` and the second letter is
// `from`, derive/map the second letter to `to`.
struct PairAlias {
    char first = '\0';
    char from = '\0';
    char to = '\0';
};

// Declarative scheme description separating table/input rules from hook plumbing.
struct Scheme {
    std::string name = "jde";

    // Pairwise alias derivation (e.g. xo->xq, qo->qx, cl->cs, zl->zs).
    std::vector<PairAlias> pair_aliases;
    std::size_t alias_min_len = 4;
    std::size_t alias_max_len = 8;
    bool alias_exclude_abbreviated = true;
    bool alias_remap_input_keys = true;

    // Auxiliary code filtering (e.g. 4-code base + 1 aux letter for 2-char words).
    bool aux_enabled = true;
    std::size_t aux_base_len = 4;
    std::size_t aux_word_char_len = 2;

    // Placeholder slot policy: when first table match equals `placeholder_token`
    // on a code of `placeholder_code_len` (unless exempt), yield slot 0 to
    // Doubao's top native candidate.
    std::string placeholder_token;
    std::size_t placeholder_code_len = 4;
    std::vector<std::string> placeholder_exempt_codes;

    // Single-char filter policy ("仅挂接单字").
    std::size_t single_char_code_len = 4;
    bool single_char_keep_native_first = true;

    // Candidate count limits.
    std::size_t short_code_max_len = 3;
    std::size_t short_code_limit = 3;
    std::size_t max_candidates = 9;

    // Keyboard interaction flags.
    bool enable_semicolon_apostrophe = true;
    bool direct_short_code_select = true;
    bool tab_page_down = true;

    // Full-pinyin abbreviated sentence bridge ("全拼简句模式"):
    // When enabled (with Doubao set to Full Pinyin), translates Xiaohe shuangpin
    // keystrokes into full pinyin for valid double-pinyin sequences and into
    // initials sequences (e.g. wjyglz -> wjyglz, vyuma -> zhyshma) for abbreviated
    // sentences so Doubao's native+cloud sentence engine handles them seamlessly.
    bool full_pinyin_bridge = false;
};

// Built-in default scheme matching JDE (简单鹤) v6.1 behavior.
Scheme DefaultJdeScheme();

// Built-in generic table scheme (Wubi / Zhengma / plain code table).
Scheme GenericTableScheme();

// Apply optional INI-style overrides from a stream or file (scheme.ini).
// Unknown keys are ignored; returns false only if file cannot be opened.
bool LoadSchemeOverrides(std::istream& input, Scheme& scheme);
bool LoadSchemeOverridesFile(const std::filesystem::path& path, Scheme& scheme);

}  // namespace doubao_table::core
