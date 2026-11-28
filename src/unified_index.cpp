#include "unified_index.h"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>

namespace doubao_table {
namespace {

std::uint16_t ReadU16(const std::uint8_t* p) {
    return static_cast<std::uint16_t>(p[0] | (p[1] << 8));
}

std::uint32_t ReadU32(const std::uint8_t* p) {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

}  // namespace

bool UnifiedIndex::Load(const std::wstring& path) {
    std::ifstream input(std::filesystem::path(path), std::ios::binary);
    if (!input) {
        return false;
    }
    input.seekg(0, std::ios::end);
    const std::streamoff size = input.tellg();
    if (size < 40) {
        return false;
    }
    input.seekg(0, std::ios::beg);
    data_.resize(static_cast<std::size_t>(size));
    input.read(reinterpret_cast<char*>(data_.data()), size);
    if (!input) {
        data_.clear();
        return false;
    }

    const std::uint8_t* p = data_.data();
    if (std::memcmp(p, "DBIX", 4) != 0 || ReadU32(p + 4) != 1) {
        data_.clear();
        return false;
    }
    base_count_ = ReadU32(p + 8);
    entry_count_ = ReadU32(p + 12);
    pool_size_ = ReadU32(p + 16);
    base_off_ = ReadU32(p + 20);
    entry_off_ = ReadU32(p + 24);
    pool_off_ = ReadU32(p + 28);
    if (base_off_ < 40 || entry_off_ < base_off_ ||
        pool_off_ < entry_off_ || pool_off_ + pool_size_ > data_.size()) {
        data_.clear();
        return false;
    }
    if (base_off_ + base_count_ * 16u > entry_off_ ||
        entry_off_ + entry_count_ * 32u > pool_off_) {
        data_.clear();
        return false;
    }
    return true;
}

std::vector<UnifiedEntry> UnifiedIndex::Lookup(const std::string& base) const {
    std::vector<UnifiedEntry> result;
    if (data_.empty() || base.empty()) {
        return result;
    }

    std::uint32_t low = 0;
    std::uint32_t high = base_count_;
    std::uint32_t found = base_count_;
    while (low < high) {
        const std::uint32_t mid = low + (high - low) / 2;
        const std::uint8_t* record = data_.data() + base_off_ + mid * 16u;
        const std::uint32_t off = ReadU32(record);
        const std::uint16_t len = ReadU16(record + 4);
        if (off + len > pool_size_) {
            break;
        }
        const int cmp = std::memcmp(data_.data() + pool_off_ + off, base.data(),
                                    std::min<std::size_t>(len, base.size()));
        const bool equal = cmp == 0 && len == base.size();
        if (equal) {
            found = mid;
            break;
        }
        if (cmp < 0 || (cmp == 0 && len < base.size())) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    if (found == base_count_) {
        return result;
    }

    const std::uint8_t* record = data_.data() + base_off_ + found * 16u;
    const std::uint32_t start = ReadU32(record + 8);
    const std::uint32_t count = ReadU32(record + 12);
    if (start > entry_count_ || count > entry_count_ - start) {
        return result;
    }
    result.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
        const std::uint8_t* entry = data_.data() + entry_off_ + (start + i) * 32u;
        const std::uint32_t word_off = ReadU32(entry);
        const std::uint16_t word_len = ReadU16(entry + 4);
        const std::uint16_t char_len = ReadU16(entry + 6);
        const std::uint8_t source = entry[8];
        const std::uint32_t aux_mask = ReadU32(entry + 10);
        const std::uint32_t simple_off = ReadU32(entry + 14);
        const std::uint16_t simple_len = ReadU16(entry + 18);
        const std::uint32_t rank = ReadU32(entry + 22);
        if (word_off + word_len > pool_size_ || simple_off + simple_len > pool_size_) {
            continue;
        }
        UnifiedEntry value;
        value.word.assign(reinterpret_cast<const char*>(data_.data() + pool_off_ + word_off),
                          word_len);
        value.simplehe.assign(
            reinterpret_cast<const char*>(data_.data() + pool_off_ + simple_off),
            simple_len);
        value.char_len = char_len;
        value.source = source;
        value.aux_mask = aux_mask;
        value.rank = rank;
        result.push_back(std::move(value));
    }
    return result;
}

}  // namespace doubao_table
