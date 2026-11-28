#pragma once

#include "core/scheme.h"

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace doubao_table::core {

// Evaluates pairwise phonetic alias rules (Rime-style speller derivation).
class AliasEngine {
public:
    AliasEngine() = default;
    explicit AliasEngine(const Scheme& scheme);
    AliasEngine(std::vector<PairAlias> rules, std::size_t min_len, std::size_t max_len);

    bool empty() const { return rules_.empty(); }
    std::size_t min_len() const { return min_len_; }
    std::size_t max_len() const { return max_len_; }

    // Map the second key of a 2-key syllable pair; returns `second` if no rule matches.
    char MapPairSecond(char first, char second) const;

    // Map all complete 2-key pairs in `code` when code length is in [min_len, max_len].
    // Trailing odd letter (e.g. 5th/7th key) is preserved unchanged.
    std::string MapFullCode(std::string_view code) const;

    // Generate original code followed by all derived alias combinations within [min_len, max_len].
    // Always returns at least {code} when code is non-empty.
    std::vector<std::string> ExpandVariants(std::string_view code) const;

private:
    std::vector<PairAlias> rules_;
    std::size_t min_len_ = 4;
    std::size_t max_len_ = 8;
};

}  // namespace doubao_table::core
