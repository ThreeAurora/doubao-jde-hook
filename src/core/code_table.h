#pragma once

#include "core/alias_rule.h"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <istream>
#include <string>
#include <string_view>
#include <vector>

namespace doubao_table::core {

struct TableEntry {
    std::string code;
    std::string text;
    int weight = 0;
    std::size_t order = 0;
};

// Pure table dictionary (Fcitx5 TableBasedDictionary-inspired):
// handles parsing, prefix/exact lookup, and file modification hot-reload.
class CodeTable {
public:
    bool Load(const std::filesystem::path& path);
    bool LoadFromStream(std::istream& input);
    bool ReloadIfChanged(const std::filesystem::path& path);
    bool NeedsReload(const std::filesystem::path& path) const;

    bool loaded() const { return loaded_; }
    std::size_t size() const { return entries_.size(); }

    // Exact + prefix match for a single code.
    std::vector<std::string> Lookup(std::string_view code, std::size_t limit,
                                    bool exclude_abbreviated = false) const;

    // Lookup across original code + alias variants, interleaving rank-by-rank.
    std::vector<std::string> Matches(std::string_view code, std::size_t limit,
                                     const AliasEngine& aliases,
                                     bool exclude_abbreviated_on_alias = true) const;

private:
    std::vector<TableEntry> entries_;
    bool loaded_ = false;
    std::filesystem::file_time_type last_write_time_{};
    std::uintmax_t last_file_size_ = 0;
};

}  // namespace doubao_table::core
