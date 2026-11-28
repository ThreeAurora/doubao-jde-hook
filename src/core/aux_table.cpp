#include "core/aux_table.h"

#include "common/utf8.h"

#include <fstream>
#include <system_error>

namespace doubao_table::core {

bool AuxTable::LoadFromStream(std::istream& input) {
    std::unordered_map<char32_t, std::string> loaded;
    std::string line;
    bool first = true;
    while (std::getline(input, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (first) {
            first = false;
            common::StripUtf8Bom(line);
            if (line.rfind("char\t", 0) == 0) {
                continue;
            }
        }
        const auto tab = line.find('\t');
        if (tab == std::string::npos || tab == 0) {
            continue;
        }
        const auto cps = common::DecodeUtf8Codepoints(std::string_view(line).substr(0, tab));
        if (!cps.empty()) {
            loaded[cps[0]] = line.substr(tab + 1);
        }
    }
    if (input.bad()) {
        return false;
    }
    map_ = std::move(loaded);
    loaded_ = true;
    return true;
}

bool AuxTable::Load(const std::filesystem::path& path) {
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

bool AuxTable::ReloadIfChanged(const std::filesystem::path& path) {
    std::error_code ec;
    const auto mtime = std::filesystem::last_write_time(path, ec);
    if (ec) {
        return loaded_;
    }
    const auto fsize = std::filesystem::file_size(path, ec);
    if (ec) {
        return loaded_;
    }
    if (loaded_ && mtime == last_write_time_ && fsize == last_file_size_) {
        return true;
    }
    return Load(path);
}

bool AuxTable::WordHasAux(std::string_view utf8_word, char aux) const {
    if (!loaded_ || utf8_word.empty()) {
        return false;
    }
    const auto cps = common::DecodeUtf8Codepoints(utf8_word);
    for (const char32_t cp : cps) {
        const auto it = map_.find(cp);
        if (it != map_.end() && it->second.find(aux) != std::string::npos) {
            return true;
        }
    }
    return false;
}

}  // namespace doubao_table::core
