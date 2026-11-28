#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace doubao_table {

struct Entry {
    std::string code;
    std::string text;
    int weight = 0;
    std::size_t order = 0;
};

class CodeTable {
public:
    bool Load(const std::wstring& path);
    std::size_t size() const { return entries_.size(); }

    std::vector<std::string> Matches(const std::string& code, std::size_t limit) const;

private:
    std::vector<Entry> entries_;
};

}  // namespace doubao_table
