#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace doubao_table::core {

struct UnifiedEntry {
    std::string word;
    std::string simplehe;
    std::uint16_t char_len = 0;
    std::uint8_t source = 0;  // 0=simple, 1=both, 2=doubao
    std::uint32_t aux_mask = 0;
    std::uint32_t rank = 0;
};

// Compact read-only DBIX v1 binary dictionary index (optional).
class UnifiedIndex {
public:
    bool Load(const std::filesystem::path& path);
    bool loaded() const { return !data_.empty(); }
    std::uint32_t size() const { return entry_count_; }

    std::vector<UnifiedEntry> Lookup(std::string_view base) const;

private:
    std::vector<std::uint8_t> data_;
    std::uint32_t base_count_ = 0;
    std::uint32_t entry_count_ = 0;
    std::uint32_t pool_size_ = 0;
    std::uint32_t base_off_ = 0;
    std::uint32_t entry_off_ = 0;
    std::uint32_t pool_off_ = 0;
};

}  // namespace doubao_table::core
