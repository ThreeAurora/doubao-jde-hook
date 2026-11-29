#include "core/code_table.h"

#include "common/utf8.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <fstream>
#include <system_error>

namespace doubao_table::core {
namespace {

bool HasPrefix(std::string_view value, std::string_view prefix) {
    return value.size() >= prefix.size() && value.substr(0, prefix.size()) == prefix;
}

}  // namespace

bool CodeTable::LoadFromStream(std::istream& input) {
    std::vector<TableEntry> loaded;
    std::string line;
    std::size_t order = 0;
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
        if (line.empty() || line[0] == '#') {
            continue;
        }

        const auto separator = std::find_if(line.begin(), line.end(),
                                            [](unsigned char c) { return std::isspace(c) != 0; });
        if (separator == line.begin() || separator == line.end()) {
            continue;
        }

        TableEntry entry;
        entry.code.assign(line.begin(), separator);
        const auto text_begin = std::find_if_not(
            separator, line.end(), [](unsigned char c) { return std::isspace(c) != 0; });
        if (text_begin == line.end()) {
            continue;
        }
        entry.text.assign(text_begin, line.end());
        entry.order = order++;

        const auto last_space =
            std::find_if(entry.text.rbegin(), entry.text.rend(), [](unsigned char c) {
                return std::isspace(c) != 0;
            }).base();
        if (last_space != entry.text.begin() && last_space != entry.text.end()) {
            const std::string possible_weight(last_space, entry.text.end());
            int weight = 0;
            const auto result = std::from_chars(
                possible_weight.data(), possible_weight.data() + possible_weight.size(), weight);
            if (result.ec == std::errc{} &&
                result.ptr == possible_weight.data() + possible_weight.size()) {
                entry.weight = weight;
                entry.text = common::TrimAscii(std::string_view(
                    entry.text.data(), static_cast<std::size_t>(last_space - entry.text.begin())));
            }
        }
        if (!entry.text.empty()) {
            loaded.push_back(std::move(entry));
        }
    }

    if (input.bad()) {
        return false;
    }

    std::stable_sort(loaded.begin(), loaded.end(),
                     [](const TableEntry& left, const TableEntry& right) {
                         if (left.code != right.code) {
                             return left.code < right.code;
                         }
                         if (left.weight != right.weight) {
                             return left.weight > right.weight;
                         }
                         return left.order < right.order;
                     });

    entries_ = std::move(loaded);
    loaded_ = true;
    return true;
}

bool CodeTable::Load(const std::filesystem::path& path) {
    std::error_code ec;
    const auto mtime = std::filesystem::last_write_time(path, ec);
    const auto fsize = std::filesystem::file_size(path, ec);

    std::ifstream input(path, std::ios::binary);
    if (!input) {
        return false;
    }
    if (!LoadFromStream(input)) {
        return false;
    }
    if (!ec) {
        last_write_time_ = mtime;
        last_file_size_ = fsize;
    }
    return true;
}

bool CodeTable::ReloadIfChanged(const std::filesystem::path& path) {
    return NeedsReload(path) ? Load(path) : loaded_;
}

bool CodeTable::NeedsReload(const std::filesystem::path& path) const {
    std::error_code ec;
    const auto mtime = std::filesystem::last_write_time(path, ec);
    if (ec) {
        return false;
    }
    const auto fsize = std::filesystem::file_size(path, ec);
    return !ec && (!loaded_ || mtime != last_write_time_ || fsize != last_file_size_);
}

std::vector<std::string> CodeTable::Lookup(std::string_view code, std::size_t limit,
                                           bool exclude_abbreviated) const {
    if (code.empty() || limit == 0 || entries_.empty()) {
        return {};
    }

    const auto begin = std::lower_bound(
        entries_.begin(), entries_.end(), code,
        [](const TableEntry& entry, std::string_view value) { return entry.code < value; });
    const auto eligible = [&](const TableEntry& entry) {
        return !exclude_abbreviated || entry.code.size() == common::Utf8CharLength(entry.text) * 2;
    };
    const auto ranks_before = [&](const TableEntry* a, const TableEntry* b) {
        const bool a_exact = a->code == code;
        const bool b_exact = b->code == code;
        if (a_exact != b_exact) {
            return a_exact;
        }
        if (a->weight != b->weight) {
            return a->weight > b->weight;
        }
        return a->order < b->order;
    };

    std::vector<const TableEntry*> matches;
    if (limit <= 3) {
        // The keyboard hook only needs the first three distinct texts. Keep
        // that ranked set while scanning, even for a large one-letter prefix.
        matches.reserve(limit);
        for (auto it = begin; it != entries_.end() && HasPrefix(it->code, code); ++it) {
            if (!eligible(*it) ||
                (matches.size() == limit && !ranks_before(&*it, matches.back()))) {
                continue;
            }
            const auto duplicate =
                std::find_if(matches.begin(), matches.end(),
                             [&](const TableEntry* entry) { return entry->text == it->text; });
            if (duplicate != matches.end()) {
                if (!ranks_before(&*it, *duplicate)) {
                    continue;
                }
                matches.erase(duplicate);
            } else if (matches.size() == limit) {
                matches.pop_back();
            }
            matches.insert(std::lower_bound(matches.begin(), matches.end(), &*it, ranks_before),
                           &*it);
        }
    } else {
        for (auto it = begin; it != entries_.end() && HasPrefix(it->code, code); ++it) {
            if (eligible(*it)) {
                matches.push_back(&*it);
            }
        }
        std::stable_sort(matches.begin(), matches.end(), ranks_before);
    }

    std::vector<std::string> output;
    output.reserve(std::min(limit, matches.size()));
    for (const auto* entry : matches) {
        const auto& text = entry->text;
        if (std::find(output.begin(), output.end(), text) == output.end()) {
            output.push_back(text);
            if (output.size() == limit) {
                break;
            }
        }
    }
    return output;
}

std::vector<std::string> CodeTable::Matches(std::string_view code, std::size_t limit,
                                            const AliasEngine& aliases,
                                            bool exclude_abbreviated_on_alias) const {
    if (code.empty() || limit == 0) {
        return {};
    }
    const auto variants = aliases.ExpandVariants(code);
    if (variants.size() <= 1) {
        return Lookup(code, limit, false);
    }

    std::vector<std::vector<std::string>> per_variant;
    per_variant.reserve(variants.size());
    for (std::size_t index = 0; index < variants.size(); ++index) {
        const bool exclude_abbrev = (index != 0) && exclude_abbreviated_on_alias;
        per_variant.push_back(Lookup(variants[index], limit, exclude_abbrev));
    }

    std::vector<std::string> output;
    output.reserve(limit);
    for (std::size_t rank = 0; output.size() < limit; ++rank) {
        bool added = false;
        for (const auto& candidates : per_variant) {
            if (rank >= candidates.size()) {
                continue;
            }
            const auto& text = candidates[rank];
            if (std::find(output.begin(), output.end(), text) == output.end()) {
                output.push_back(text);
                added = true;
                if (output.size() == limit) {
                    break;
                }
            }
        }
        if (!added) {
            break;
        }
    }
    return output;
}

}  // namespace doubao_table::core
