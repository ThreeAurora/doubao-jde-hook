#include "code_table.h"
#include "alias.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <filesystem>
#include <fstream>

namespace doubao_table {
namespace {

std::string Trim(std::string value) {
    const auto first = std::find_if_not(value.begin(), value.end(), [](unsigned char c) {
        return std::isspace(c) != 0;
    });
    const auto last = std::find_if_not(value.rbegin(), value.rend(), [](unsigned char c) {
        return std::isspace(c) != 0;
    }).base();
    if (first >= last) {
        return {};
    }
    return std::string(first, last);
}

bool HasPrefix(const std::string& value, const std::string& prefix) {
    return value.size() >= prefix.size() &&
           std::equal(prefix.begin(), prefix.end(), value.begin());
}

std::size_t Utf8Length(const std::string& value) {
    std::size_t length = 0;
    for (const unsigned char byte : value) {
        if ((byte & 0xc0) != 0x80) {
            ++length;
        }
    }
    return length;
}

std::vector<std::string> AliasVariants(const std::string& code) {
    if (code.size() < 4 || code.size() > 8) {
        return {};
    }
    const std::size_t paired_length = code.size() - (code.size() % 2);
    std::vector<std::string> variants{code};
    for (std::size_t offset = 0; offset + 1 < paired_length; offset += 2) {
        const char mapped = AliasSecond(code[offset], code[offset + 1]);
        if (mapped == code[offset + 1]) {
            continue;
        }
        const std::size_t count = variants.size();
        for (std::size_t index = 0; index < count; ++index) {
            std::string variant = variants[index];
            variant[offset + 1] = mapped;
            variants.push_back(std::move(variant));
        }
    }
    variants.erase(std::unique(variants.begin(), variants.end()), variants.end());
    return variants;
}

// 1 = complete code (a single character, or two keys per character),
// 2 = short form (one key per character), 0 = neither.
int EntryKind(const Entry& entry) {
    const std::size_t chars = Utf8Length(entry.text);
    if (chars <= 1) {
        return 1;
    }
    if (entry.code.size() == chars * 2) {
        return 1;
    }
    if (entry.code.size() == chars) {
        return 2;
    }
    return 0;
}

}  // namespace

bool CodeTable::Load(const std::wstring& path) {
    std::ifstream input(std::filesystem::path(path), std::ios::binary);
    if (!input) {
        return false;
    }

    std::vector<Entry> loaded;
    std::string line;
    std::size_t order = 0;
    while (std::getline(input, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (order == 0 && line.size() >= 3 &&
            static_cast<unsigned char>(line[0]) == 0xef &&
            static_cast<unsigned char>(line[1]) == 0xbb &&
            static_cast<unsigned char>(line[2]) == 0xbf) {
            line.erase(0, 3);
        }
        line = Trim(std::move(line));
        if (line.empty() || line[0] == '#') {
            continue;
        }

        const auto separator = std::find_if(line.begin(), line.end(), [](unsigned char c) {
            return std::isspace(c) != 0;
        });
        if (separator == line.begin() || separator == line.end()) {
            continue;
        }

        Entry entry;
        entry.code = std::string(line.begin(), separator);
        auto text_begin = std::find_if_not(separator, line.end(), [](unsigned char c) {
            return std::isspace(c) != 0;
        });
        if (text_begin == line.end()) {
            continue;
        }
        entry.text = std::string(text_begin, line.end());
        entry.order = order++;

        const auto last_space = std::find_if(entry.text.rbegin(), entry.text.rend(), [](unsigned char c) {
            return std::isspace(c) != 0;
        }).base();
        if (last_space != entry.text.begin() && last_space != entry.text.end()) {
            const std::string possible_weight(last_space, entry.text.end());
            int weight = 0;
            const auto result = std::from_chars(possible_weight.data(),
                                                possible_weight.data() + possible_weight.size(), weight);
            if (result.ec == std::errc{} && result.ptr == possible_weight.data() + possible_weight.size()) {
                entry.weight = weight;
                entry.text = Trim(std::string(entry.text.begin(), last_space));
            }
        }
        if (!entry.text.empty()) {
            loaded.push_back(std::move(entry));
        }
    }

    if (input.bad()) {
        return false;
    }
    std::stable_sort(loaded.begin(), loaded.end(), [](const Entry& left, const Entry& right) {
        if (left.code != right.code) {
            return left.code < right.code;
        }
        if (left.weight != right.weight) {
            return left.weight > right.weight;
        }
        return left.order < right.order;
    });

    entries_ = std::move(loaded);
    return true;
}

std::vector<std::string> CodeTable::Matches(const std::string& code, std::size_t limit,
                                            bool full_first) const {
    if (code.empty() || limit == 0) {
        return {};
    }

    std::size_t cap = limit;
    auto collect = [&](const std::string& lookup_code, bool exclude_abbreviated, int wanted) {
        std::vector<std::size_t> matches;
        const auto begin = std::lower_bound(entries_.begin(), entries_.end(), lookup_code,
            [](const Entry& entry, const std::string& value) { return entry.code < value; });
        for (auto it = begin; it != entries_.end() && HasPrefix(it->code, lookup_code); ++it) {
            if (exclude_abbreviated && it->code.size() != Utf8Length(it->text) * 2) {
                continue;
            }
            if (wanted != 0 && EntryKind(*it) != wanted) {
                continue;
            }
            matches.push_back(static_cast<std::size_t>(std::distance(entries_.begin(), it)));
        }
        std::stable_sort(matches.begin(), matches.end(), [&](std::size_t left, std::size_t right) {
            const auto& a = entries_[left];
            const auto& b = entries_[right];
            const bool a_exact = a.code == lookup_code;
            const bool b_exact = b.code == lookup_code;
            if (a_exact != b_exact) {
                return a_exact;
            }
            if (a.weight != b.weight) {
                return a.weight > b.weight;
            }
            return a.order < b.order;
        });
        std::vector<std::string> output;
        output.reserve(std::min(cap, matches.size()));
        for (const auto index : matches) {
            const auto& text = entries_[index].text;
            if (std::find(output.begin(), output.end(), text) == output.end()) {
                output.push_back(text);
                if (output.size() == cap) {
                    break;
                }
            }
        }
        return output;
    };

    auto gather = [&](int wanted) {
        const auto variants = AliasVariants(code);
        if (variants.size() <= 1) {
            return collect(code, false, wanted);
        }
        std::vector<std::vector<std::string>> per_variant;
        per_variant.reserve(variants.size());
        for (std::size_t index = 0; index < variants.size(); ++index) {
            per_variant.push_back(collect(variants[index], index != 0, wanted));
        }
        std::vector<std::string> output;
        output.reserve(cap);
        for (std::size_t rank = 0; output.size() < cap; ++rank) {
            bool added = false;
            for (const auto& candidates : per_variant) {
                if (rank >= candidates.size()) {
                    continue;
                }
                const auto& text = candidates[rank];
                if (std::find(output.begin(), output.end(), text) == output.end()) {
                    output.push_back(text);
                    added = true;
                    if (output.size() == cap) {
                        break;
                    }
                }
            }
            if (!added) {
                break;
            }
        }
        return output;
    };

    if (!full_first) {
        cap = limit;
        return gather(0);
    }
    cap = limit;
    auto output = gather(1);
    // Below four keys the input is still one syllable or one character: a short
    // form there would sit next to doubao's own first choice and get picked by
    // accident, so it stays out entirely.
    if (output.size() >= cap || code.size() < 4) {
        return output;
    }
    // A complete code keeps every slot it earns. A short form may only fill
    // the tail of the list, one entry at most, so it can never push a real
    // candidate out of position and never floods the list.
    cap = 1;
    for (const auto& text : gather(2)) {
        if (std::find(output.begin(), output.end(), text) == output.end()) {
            output.push_back(text);
        }
    }
    return output;
}

bool CodeTable::HasComplete(const std::string& code) const {
    if (code.empty()) {
        return false;
    }
    const auto begin = std::lower_bound(entries_.begin(), entries_.end(), code,
        [](const Entry& entry, const std::string& value) { return entry.code < value; });
    for (auto it = begin; it != entries_.end() && HasPrefix(it->code, code); ++it) {
        if (EntryKind(*it) == 1) {
            return true;
        }
    }
    return false;
}

}  // namespace doubao_table
