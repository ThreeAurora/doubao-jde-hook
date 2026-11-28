#pragma once

#include <string>

namespace doubao_table {

inline char AliasSecond(char first, char second) {
    if (first == 'x' && second == 'o') {
        return 'q';
    }
    if (first == 'q' && second == 'o') {
        return 'x';
    }
    if (first == 'c' && second == 'l') {
        return 's';
    }
    if (first == 'z' && second == 'l') {
        return 's';
    }
    return second;
}

inline std::string MapAliasCode(const std::string& code) {
    if (code.size() < 4 || code.size() > 8) {
        return code;
    }
    std::string mapped = code;
    const std::size_t paired_length = code.size() - (code.size() % 2);
    for (std::size_t offset = 0; offset + 1 < paired_length; offset += 2) {
        mapped[offset + 1] = AliasSecond(mapped[offset], mapped[offset + 1]);
    }
    return mapped;
}

}  // namespace doubao_table
