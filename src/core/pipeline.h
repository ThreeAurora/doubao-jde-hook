#pragma once

#include "core/alias_rule.h"
#include "core/aux_table.h"
#include "core/code_table.h"
#include "core/scheme.h"
#include "core/unified_index.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace doubao_table::core {

struct CandidateItem {
    std::string text;
    std::uint8_t source = 0;  // 0=table, 1=both, 2=native_aux
    std::uint16_t char_len = 0;
    std::uint32_t rank = 0;
};

struct PipelineRequest {
    std::string code;
    std::size_t page_size = 9;
    bool single_char_mode = false;
    std::size_t native_count = 0;
    std::string native_first_text;
    std::vector<std::string> cached_native_words;
};

struct InsertionPlan {
    std::size_t insert_index = 0;  // 0=prepend before native, 1=keep native #1
    std::vector<CandidateItem> items;
    bool aux_mode = false;
    bool placeholder_replaced = false;
};

// Pure deterministic candidate translation & filtering pipeline (Rime-inspired).
class CandidatePipeline {
public:
    CandidatePipeline(const Scheme& scheme, const CodeTable& table,
                      const AuxTable* aux = nullptr,
                      const UnifiedIndex* unified = nullptr);

    InsertionPlan Evaluate(const PipelineRequest& request) const;

    const AliasEngine& aliases() const { return aliases_; }

private:
    std::size_t ComputeLimit(const PipelineRequest& request) const;
    bool IsPlaceholderExempt(std::string_view code) const;

    const Scheme& scheme_;
    const CodeTable& table_;
    const AuxTable* aux_ = nullptr;
    const UnifiedIndex* unified_ = nullptr;
    AliasEngine aliases_;
};

}  // namespace doubao_table::core
