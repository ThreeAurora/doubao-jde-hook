#pragma once

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace doubao_table::common {

inline std::size_t Utf8CharLength(std::string_view text) {
    std::size_t count = 0;
    for (const unsigned char byte : text) {
        if ((byte & 0xC0u) != 0x80u) {
            ++count;
        }
    }
    return count;
}

inline std::string TrimAscii(std::string_view value) {
    std::size_t first = 0;
    while (first < value.size() &&
           std::isspace(static_cast<unsigned char>(value[first])) != 0) {
        ++first;
    }
    std::size_t last = value.size();
    while (last > first &&
           std::isspace(static_cast<unsigned char>(value[last - 1])) != 0) {
        --last;
    }
    return std::string(value.substr(first, last - first));
}

inline void StripUtf8Bom(std::string& line) {
    if (line.size() >= 3 &&
        static_cast<unsigned char>(line[0]) == 0xEF &&
        static_cast<unsigned char>(line[1]) == 0xBB &&
        static_cast<unsigned char>(line[2]) == 0xBF) {
        line.erase(0, 3);
    }
}

inline std::vector<char32_t> DecodeUtf8Codepoints(std::string_view text) {
    std::vector<char32_t> out;
    out.reserve(text.size());
    std::size_t i = 0;
    while (i < text.size()) {
        const unsigned char c0 = static_cast<unsigned char>(text[i]);
        if (c0 < 0x80u) {
            out.push_back(static_cast<char32_t>(c0));
            ++i;
        } else if ((c0 & 0xE0u) == 0xC0u && i + 1 < text.size()) {
            const unsigned char c1 = static_cast<unsigned char>(text[i + 1]);
            if ((c1 & 0xC0u) == 0x80u) {
                const char32_t cp =
                    ((static_cast<char32_t>(c0 & 0x1Fu) << 6) |
                     static_cast<char32_t>(c1 & 0x3Fu));
                out.push_back(cp);
                i += 2;
            } else {
                ++i;
            }
        } else if ((c0 & 0xF0u) == 0xE0u && i + 2 < text.size()) {
            const unsigned char c1 = static_cast<unsigned char>(text[i + 1]);
            const unsigned char c2 = static_cast<unsigned char>(text[i + 2]);
            if ((c1 & 0xC0u) == 0x80u && (c2 & 0xC0u) == 0x80u) {
                const char32_t cp =
                    ((static_cast<char32_t>(c0 & 0x0Fu) << 12) |
                     (static_cast<char32_t>(c1 & 0x3Fu) << 6) |
                     static_cast<char32_t>(c2 & 0x3Fu));
                out.push_back(cp);
                i += 3;
            } else {
                ++i;
            }
        } else if ((c0 & 0xF8u) == 0xF0u && i + 3 < text.size()) {
            const unsigned char c1 = static_cast<unsigned char>(text[i + 1]);
            const unsigned char c2 = static_cast<unsigned char>(text[i + 2]);
            const unsigned char c3 = static_cast<unsigned char>(text[i + 3]);
            if ((c1 & 0xC0u) == 0x80u && (c2 & 0xC0u) == 0x80u &&
                (c3 & 0xC0u) == 0x80u) {
                const char32_t cp =
                    ((static_cast<char32_t>(c0 & 0x07u) << 18) |
                     (static_cast<char32_t>(c1 & 0x3Fu) << 12) |
                     (static_cast<char32_t>(c2 & 0x3Fu) << 6) |
                     static_cast<char32_t>(c3 & 0x3Fu));
                out.push_back(cp);
                i += 4;
            } else {
                ++i;
            }
        } else {
            ++i;
        }
    }
    return out;
}

}  // namespace doubao_table::common
