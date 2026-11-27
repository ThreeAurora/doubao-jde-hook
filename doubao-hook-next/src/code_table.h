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

    // full_first: complete double-pinyin entries (two keys per character) win
    // outright; one-key-per-character short forms ("we men" typed as wm) only
    // surface when nothing complete matches, and then at most two of them. That
    // keeps short forms from flooding the candidate list or taking a slot that
    // belongs to a real code.
    std::vector<std::string> Matches(const std::string& code, std::size_t limit,
                                     bool full_first = false) const;

    // True when this code has at least one complete double-pinyin entry. Callers
    // use it to keep a short form out of the first slot when nothing complete
    // backs it up.
    bool HasComplete(const std::string& code) const;

private:
    std::vector<Entry> entries_;
};

}  // namespace doubao_table
