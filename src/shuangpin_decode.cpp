#include "shuangpin_decode.h"

#include <cstring>

#include "shuangpin_table.h"

namespace doubao_table {
namespace {

struct SortedEntry {
    const char* key;
    const char* syllable;
};

// The generated table is sorted by key, so a binary search is enough.
bool Lookup(const char* key, const char** syllable) {
    int low = 0;
    int high = kShuangpinTableSize - 1;
    while (low <= high) {
        const int mid = low + (high - low) / 2;
        const int cmp = std::strcmp(kShuangpinTable[mid].key, key);
        if (cmp == 0) {
            *syllable = kShuangpinTable[mid].syllable;
            return true;
        }
        if (cmp < 0) {
            low = mid + 1;
        } else {
            high = mid - 1;
        }
    }
    return false;
}

void Append(std::string& out, const char* text) {
    if (!out.empty()) {
        out.push_back('\'');
    }
    out += text;
}

}  // namespace

std::string SyllableForKey(const std::string& key) {
    if (key.size() != 2) {
        return {};
    }
    const char pair[3] = {key[0], key[1], '\0'};
    const char* syllable = nullptr;
    if (!Lookup(pair, &syllable)) {
        return {};
    }
    return syllable;
}

std::string InitialForLetter(char key) {
    switch (key) {
        case 'u': return "sh";
        case 'i': return "ch";
        case 'v': return "zh";
        default: break;
    }
    if (key >= 'a' && key <= 'z') {
        return std::string(1, key);
    }
    return {};
}

Decoded DecodeShuangpin(const std::string& keys) {
    Decoded result;
    if (keys.empty()) {
        return result;
    }

    // Full double-pinyin: two keys per syllable. A trailing odd key is the
    // initial of a syllable still being typed, so it extends monotonically
    // (u -> sh, ui -> shi, uiu -> shish, uiui -> shishi).
    {
        std::string full;
        bool ok = true;
        std::size_t i = 0;
        for (; i + 1 < keys.size(); i += 2) {
            const std::string syllable = SyllableForKey(keys.substr(i, 2));
            if (syllable.empty()) {
                ok = false;
                break;
            }
            Append(full, syllable.c_str());
        }
        if (ok && i < keys.size()) {
            const std::string initial = InitialForLetter(keys[i]);
            if (initial.empty()) {
                ok = false;
            } else {
                Append(full, initial.c_str());
            }
        }
        if (ok && !full.empty()) {
            result.full = std::move(full);
            result.full_ok = true;
        }
    }

    // Initials: one key per character, with sh/ch/zh spelled out.
    std::string initials;
    bool ok = true;
    for (const char key : keys) {
        const std::string initial = InitialForLetter(key);
        if (initial.empty()) {
            ok = false;
            break;
        }
        Append(initials, initial.c_str());
    }
    if (ok) {
        result.initials = std::move(initials);
        result.initials_ok = true;
    }
    return result;
}

}  // namespace doubao_table
