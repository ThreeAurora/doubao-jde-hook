#pragma once

#include <cstdint>
#include <filesystem>
#include <istream>
#include <string>
#include <string_view>
#include <unordered_map>

namespace doubao_table::core {

// Auxiliary code table (aux1.tsv): maps a Unicode character to its auxiliary
// code letters (e.g. "试\tc..."). Pure standard C++17 with hot-reload support.
class AuxTable {
public:
    bool Load(const std::filesystem::path& path);
    bool LoadFromStream(std::istream& input);
    bool ReloadIfChanged(const std::filesystem::path& path);

    bool loaded() const { return loaded_; }
    std::size_t size() const { return map_.size(); }

    // Returns true if any character in `utf8_word` has `aux` in its aux codes.
    bool WordHasAux(std::string_view utf8_word, char aux) const;

private:
    std::unordered_map<char32_t, std::string> map_;
    bool loaded_ = false;
    std::filesystem::file_time_type last_write_time_{};
    std::uintmax_t last_file_size_ = 0;
};

}  // namespace doubao_table::core
