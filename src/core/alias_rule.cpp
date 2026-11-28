#include "core/alias_rule.h"

#include <algorithm>
#include <utility>

namespace doubao_table::core {

AliasEngine::AliasEngine(const Scheme& scheme)
    : rules_(scheme.pair_aliases),
      min_len_(scheme.alias_min_len),
      max_len_(scheme.alias_max_len) {}

AliasEngine::AliasEngine(std::vector<PairAlias> rules, std::size_t min_len, std::size_t max_len)
    : rules_(std::move(rules)), min_len_(min_len), max_len_(max_len) {}

char AliasEngine::MapPairSecond(char first, char second) const {
    for (const auto& rule : rules_) {
        if (rule.first == first && rule.from == second) {
            return rule.to;
        }
    }
    return second;
}

std::string AliasEngine::MapFullCode(std::string_view code) const {
    std::string mapped(code);
    if (rules_.empty() || code.size() < min_len_ || code.size() > max_len_) {
        return mapped;
    }
    const std::size_t paired_length = code.size() - (code.size() % 2);
    for (std::size_t offset = 0; offset + 1 < paired_length; offset += 2) {
        mapped[offset + 1] = MapPairSecond(mapped[offset], mapped[offset + 1]);
    }
    return mapped;
}

std::vector<std::string> AliasEngine::ExpandVariants(std::string_view code) const {
    if (code.empty()) {
        return {};
    }
    std::vector<std::string> variants;
    variants.emplace_back(code);
    if (rules_.empty() || code.size() < min_len_ || code.size() > max_len_) {
        return variants;
    }
    const std::size_t paired_length = code.size() - (code.size() % 2);
    for (std::size_t offset = 0; offset + 1 < paired_length; offset += 2) {
        const char mapped = MapPairSecond(code[offset], code[offset + 1]);
        if (mapped == code[offset + 1]) {
            continue;
        }
        const std::size_t count = variants.size();
        for (std::size_t index = 0; index < count; ++index) {
            std::string variant = variants[index];
            variant[offset + 1] = mapped;
            if (std::find(variants.begin(), variants.end(), variant) == variants.end()) {
                variants.push_back(std::move(variant));
            }
        }
    }
    return variants;
}

}  // namespace doubao_table::core
