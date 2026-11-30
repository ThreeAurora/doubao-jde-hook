#include "core/scheme.h"

#include "common/utf8.h"

#include <charconv>
#include <fstream>
#include <sstream>

namespace doubao_table::core {
namespace {

bool ParseBool(std::string_view value, bool fallback) {
    if (value == "1" || value == "true" || value == "TRUE" || value == "yes" || value == "on") {
        return true;
    }
    if (value == "0" || value == "false" || value == "FALSE" || value == "no" || value == "off") {
        return false;
    }
    return fallback;
}

std::size_t ParseSize(std::string_view value, std::size_t fallback) {
    std::size_t parsed = 0;
    const auto res = std::from_chars(value.data(), value.data() + value.size(), parsed);
    if (res.ec == std::errc{} && res.ptr == value.data() + value.size()) {
        return parsed;
    }
    return fallback;
}

std::vector<std::string> SplitCsv(std::string_view value) {
    std::vector<std::string> out;
    std::size_t start = 0;
    while (start <= value.size()) {
        const std::size_t comma = value.find(',', start);
        const std::size_t end = comma == std::string_view::npos ? value.size() : comma;
        const std::string item = common::TrimAscii(value.substr(start, end - start));
        if (!item.empty()) {
            out.push_back(item);
        }
        if (comma == std::string_view::npos) {
            break;
        }
        start = comma + 1;
    }
    return out;
}

std::vector<PairAlias> ParseAliases(std::string_view value) {
    std::vector<PairAlias> aliases;
    for (const auto& token : SplitCsv(value)) {
        // Format: "xo=xq" or "xo->xq"
        std::string left;
        std::string right;
        if (const auto arrow = token.find("->"); arrow != std::string::npos) {
            left = common::TrimAscii(std::string_view(token).substr(0, arrow));
            right = common::TrimAscii(std::string_view(token).substr(arrow + 2));
        } else if (const auto eq = token.find('='); eq != std::string::npos) {
            left = common::TrimAscii(std::string_view(token).substr(0, eq));
            right = common::TrimAscii(std::string_view(token).substr(eq + 1));
        }
        if (left.size() == 2 && right.size() == 2 && left[0] == right[0] && left[1] != right[1]) {
            aliases.push_back(PairAlias{left[0], left[1], right[1]});
        }
    }
    return aliases;
}

}  // namespace

Scheme DefaultJdeScheme() {
    Scheme s;
    s.name = "jde";
    s.pair_aliases = {
        {'x', 'o', 'q'},
        {'q', 'o', 'x'},
        {'c', 'l', 's'},
        {'z', 'l', 's'},
    };
    // 飞键是音节级的：声母键 + 韵母键两键就要能改写，所以下限必须是 2。
    // 之前是 4，导致 qo/xo/cl/zl 这类两键组合永远不进别名展开，只剩四码词生效。
    s.alias_min_len = 2;
    s.alias_max_len = 8;
    s.alias_exclude_abbreviated = true;
    s.alias_remap_input_keys = true;

    s.aux_enabled = true;
    s.aux_base_len = 4;
    s.aux_word_char_len = 2;

    s.placeholder_token = "\xE2\x91\xA0";  // UTF-8 "①"
    s.placeholder_code_len = 4;
    s.placeholder_exempt_codes = {"ofyu"};

    s.single_char_code_len = 4;
    s.single_char_keep_native_first = true;

    s.short_code_max_len = 3;
    s.short_code_limit = 3;
    s.max_candidates = 9;

    s.enable_semicolon_apostrophe = true;
    s.direct_short_code_select = true;
    s.tab_page_down = true;
    return s;
}

Scheme GenericTableScheme() {
    Scheme s;
    s.name = "generic";
    s.pair_aliases.clear();
    s.alias_remap_input_keys = false;
    s.aux_enabled = false;
    s.placeholder_token.clear();
    s.placeholder_exempt_codes.clear();
    s.single_char_keep_native_first = false;
    s.short_code_max_len = 0;
    s.short_code_limit = 9;
    s.max_candidates = 9;
    s.enable_semicolon_apostrophe = true;
    s.direct_short_code_select = false;
    s.tab_page_down = true;
    return s;
}

bool LoadSchemeOverrides(std::istream& input, Scheme& scheme) {
    std::string line;
    bool first_line = true;
    while (std::getline(input, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (first_line) {
            first_line = false;
            common::StripUtf8Bom(line);
        }
        line = common::TrimAscii(line);
        if (line.empty() || line[0] == '#' || line[0] == ';' || line[0] == '[') {
            continue;
        }
        const auto eq = line.find('=');
        if (eq == std::string::npos) {
            continue;
        }
        const std::string key = common::TrimAscii(std::string_view(line).substr(0, eq));
        const std::string val = common::TrimAscii(std::string_view(line).substr(eq + 1));

        if (key == "preset") {
            if (val == "generic") {
                scheme = GenericTableScheme();
            } else if (val == "jde") {
                scheme = DefaultJdeScheme();
            }
        } else if (key == "name") {
            scheme.name = val;
        } else if (key == "pair_aliases") {
            scheme.pair_aliases = ParseAliases(val);
        } else if (key == "alias_min_len") {
            scheme.alias_min_len = ParseSize(val, scheme.alias_min_len);
        } else if (key == "alias_max_len") {
            scheme.alias_max_len = ParseSize(val, scheme.alias_max_len);
        } else if (key == "alias_exclude_abbreviated") {
            scheme.alias_exclude_abbreviated = ParseBool(val, scheme.alias_exclude_abbreviated);
        } else if (key == "alias_remap_input_keys") {
            scheme.alias_remap_input_keys = ParseBool(val, scheme.alias_remap_input_keys);
        } else if (key == "aux_enabled") {
            scheme.aux_enabled = ParseBool(val, scheme.aux_enabled);
        } else if (key == "aux_base_len") {
            scheme.aux_base_len = ParseSize(val, scheme.aux_base_len);
        } else if (key == "aux_word_char_len") {
            scheme.aux_word_char_len = ParseSize(val, scheme.aux_word_char_len);
        } else if (key == "placeholder_token") {
            scheme.placeholder_token = val;
        } else if (key == "placeholder_code_len") {
            scheme.placeholder_code_len = ParseSize(val, scheme.placeholder_code_len);
        } else if (key == "placeholder_exempt_codes") {
            scheme.placeholder_exempt_codes = SplitCsv(val);
        } else if (key == "single_char_code_len") {
            scheme.single_char_code_len = ParseSize(val, scheme.single_char_code_len);
        } else if (key == "single_char_keep_native_first") {
            scheme.single_char_keep_native_first =
                ParseBool(val, scheme.single_char_keep_native_first);
        } else if (key == "short_code_max_len") {
            scheme.short_code_max_len = ParseSize(val, scheme.short_code_max_len);
        } else if (key == "short_code_limit") {
            scheme.short_code_limit = ParseSize(val, scheme.short_code_limit);
        } else if (key == "max_candidates") {
            scheme.max_candidates = ParseSize(val, scheme.max_candidates);
        } else if (key == "enable_semicolon_apostrophe") {
            scheme.enable_semicolon_apostrophe =
                ParseBool(val, scheme.enable_semicolon_apostrophe);
        } else if (key == "direct_short_code_select") {
            scheme.direct_short_code_select = ParseBool(val, scheme.direct_short_code_select);
        } else if (key == "tab_page_down") {
            scheme.tab_page_down = ParseBool(val, scheme.tab_page_down);
        } else if (key == "full_pinyin_bridge") {
            scheme.full_pinyin_bridge = ParseBool(val, scheme.full_pinyin_bridge);
        }
    }
    return true;
}

bool LoadSchemeOverridesFile(const std::filesystem::path& path, Scheme& scheme) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        return false;
    }
    return LoadSchemeOverrides(input, scheme);
}

}  // namespace doubao_table::core
