#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace doubao_table {

struct UnifiedEntry {
    std::string word;
    std::string simplehe;
    std::uint16_t char_len = 0;
    std::uint8_t source = 0;  // 0=simple, 1=both, 2=doubao
    std::uint32_t aux_mask = 0;
    std::uint32_t rank = 0;
};

class UnifiedIndex {
public:
    bool Load(const std::wstring& path);
    bool loaded() const { return !data_.empty(); }

    // Exact base lookup. Returns entries ordered by source/rank.
    std::vector<UnifiedEntry> Lookup(const std::string& base) const;

private:
    std::vector<std::uint8_t> data_;
    std::uint32_t base_count_ = 0;
    std::uint32_t entry_count_ = 0;
    std::uint32_t pool_size_ = 0;
    std::uint32_t base_off_ = 0;
    std::uint32_t entry_off_ = 0;
    std::uint32_t pool_off_ = 0;
};

}  // namespace doubao_table
