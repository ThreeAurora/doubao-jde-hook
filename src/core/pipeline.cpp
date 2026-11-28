#include "core/pipeline.h"

#include "common/utf8.h"

#include <algorithm>

namespace doubao_table::core {
namespace {

void AddUnique(std::vector<CandidateItem>& out, std::string_view text, std::uint8_t source,
               std::uint16_t char_len, std::uint32_t rank) {
    if (text.empty()) {
        return;
    }
    for (const auto& item : out) {
        if (item.text == text) {
            return;
        }
    }
    out.push_back(CandidateItem{std::string(text), source, char_len, rank});
}

}  // namespace

CandidatePipeline::CandidatePipeline(const Scheme& scheme, const CodeTable& table,
                                     const AuxTable* aux, const UnifiedIndex* unified)
    : scheme_(scheme), table_(table), aux_(aux), unified_(unified), aliases_(scheme) {}

std::size_t CandidatePipeline::ComputeLimit(const PipelineRequest& request) const {
    std::size_t limit = scheme_.max_candidates;
    if (scheme_.short_code_max_len > 0 && request.code.size() <= scheme_.short_code_max_len) {
        limit = std::min(limit, scheme_.short_code_limit);
    }
    const std::size_t effective_page =
        (request.page_size == 0 || request.page_size > 64) ? 9 : request.page_size;
    if (effective_page > 1 && request.native_count != 0) {
        limit = std::min(limit, effective_page - 1);
    }
    return limit;
}

bool CandidatePipeline::IsPlaceholderExempt(std::string_view code) const {
    return std::find(scheme_.placeholder_exempt_codes.begin(),
                     scheme_.placeholder_exempt_codes.end(),
                     code) != scheme_.placeholder_exempt_codes.end();
}

InsertionPlan CandidatePipeline::Evaluate(const PipelineRequest& request) const {
    InsertionPlan plan;
    if (request.code.empty()) {
        return plan;
    }

    const std::size_t limit = ComputeLimit(request);
    if (limit == 0) {
        return plan;
    }

    std::vector<CandidateItem> matches;

    // Stage 1: Translator (aux-code translator vs standard table+alias translator).
    const bool is_aux_query =
        scheme_.aux_enabled && request.code.size() == scheme_.aux_base_len + 1;
    if (is_aux_query) {
        const char aux_char = request.code[scheme_.aux_base_len];
        const std::string base_code = request.code.substr(0, scheme_.aux_base_len);
        const std::string native_base = aliases_.MapFullCode(base_code);

        // 1a. Filter simple code table entries for base_code by aux table.
        if (aux_ && aux_->loaded()) {
            for (const auto& text :
                 table_.Matches(base_code, limit, aliases_, scheme_.alias_exclude_abbreviated)) {
                if (aux_->WordHasAux(text, aux_char)) {
                    AddUnique(matches, text, 0,
                              static_cast<std::uint16_t>(common::Utf8CharLength(text)), 0);
                    plan.aux_mode = true;
                }
            }
        }

        // 1b. Optional UnifiedIndex bitmask lookup for native_base.
        if (unified_ && unified_->loaded() && aux_char >= 'a' && aux_char <= 'z') {
            const std::uint32_t aux_bit = 1u << static_cast<unsigned>(aux_char - 'a');
            const auto base_entries = unified_->Lookup(native_base);
            std::vector<std::string> allowed;
            for (const auto& entry : base_entries) {
                if (entry.char_len == scheme_.aux_word_char_len &&
                    (entry.aux_mask & aux_bit) != 0) {
                    allowed.push_back(entry.word);
                }
            }
            if (!allowed.empty()) {
                for (const auto& text : table_.Matches(base_code, limit, aliases_,
                                                       scheme_.alias_exclude_abbreviated)) {
                    if (std::find(allowed.begin(), allowed.end(), text) != allowed.end()) {
                        AddUnique(matches, text, 0,
                                  static_cast<std::uint16_t>(common::Utf8CharLength(text)), 0);
                    }
                }
                for (const auto& entry : base_entries) {
                    if (entry.char_len == scheme_.aux_word_char_len &&
                        (entry.aux_mask & aux_bit) != 0) {
                        AddUnique(matches, entry.word, entry.source, entry.char_len, entry.rank);
                    }
                }
                plan.aux_mode = true;
            }
        }

        // 1c. Filter cached 4-code native candidate pool by aux table.
        if (aux_ && aux_->loaded() && !request.cached_native_words.empty()) {
            std::uint32_t rank = 1000;
            for (const auto& text : request.cached_native_words) {
                if (aux_->WordHasAux(text, aux_char)) {
                    AddUnique(matches, text, 2,
                              static_cast<std::uint16_t>(common::Utf8CharLength(text)), rank++);
                    plan.aux_mode = true;
                }
            }
        }
    } else {
        for (const auto& text :
             table_.Matches(request.code, limit, aliases_, scheme_.alias_exclude_abbreviated)) {
            AddUnique(matches, text, 0,
                      static_cast<std::uint16_t>(common::Utf8CharLength(text)), 0);
        }
    }

    // Stage 2: Single-char filter ("仅挂接单字").
    if (request.single_char_mode && request.code.size() == scheme_.single_char_code_len) {
        matches.erase(std::remove_if(matches.begin(), matches.end(),
                                     [](const CandidateItem& item) {
                                         return item.source <= 1 && item.char_len > 1;
                                     }),
                      matches.end());
    }

    // Stage 3: Limit filter.
    if (matches.size() > limit) {
        matches.resize(limit);
    }

    if (matches.empty()) {
        return plan;
    }

    // Stage 4: Placeholder replacement & slot policy.
    const bool placeholder_first =
        !scheme_.placeholder_token.empty() &&
        matches.front().text == scheme_.placeholder_token &&
        request.code.size() == scheme_.placeholder_code_len &&
        !IsPlaceholderExempt(request.code);

    const bool single_char_yield =
        request.single_char_mode &&
        scheme_.single_char_keep_native_first &&
        request.code.size() == scheme_.single_char_code_len;

    if (request.native_count != 0 && !request.native_first_text.empty() &&
        (placeholder_first || single_char_yield)) {
        plan.insert_index = 1;
        if (placeholder_first) {
            matches.erase(matches.begin());
            plan.placeholder_replaced = true;
        }
    }

    plan.items = std::move(matches);
    return plan;
}

}  // namespace doubao_table::core
