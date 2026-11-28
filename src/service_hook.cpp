#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "service_hook.h"
#include "alias.h"

#ifdef _WIN64

#include "code_table.h"
#include "control.h"
#include "shuangpin_decode.h"
#include "unified_index.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <cwchar>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace doubao_table {
namespace {

// ImeService.exe 1.0.0.23, PE timestamp 0x6ae856b7.
constexpr DWORD kImageTimestamp = 0x6ae856b7;
constexpr DWORD kImageSize = 0x01f8d000;
constexpr DWORD kNewImageTimestamp = 0x6b0174c1;
constexpr DWORD kNewImageSize = 0x02092000;
constexpr std::size_t kNewInputState = 0x0105c410;
constexpr std::size_t kNewAssignWide = 0x00ed5760;
constexpr std::size_t kNewBuildSyllables = 0x00b27230;
constexpr std::size_t kNewMakePhrase = 0x00f12060;
constexpr std::size_t kNewInsertCandidate = 0x01159160;
constexpr std::size_t kNewCandidateCount = 0x01256de0;
constexpr std::size_t kNewHookSite = 0x0101274b;
constexpr std::size_t kNewHookReturn = kNewHookSite + 5;
constexpr std::array<unsigned char, 5> kNewHookBytes{
    0x45, 0x84, 0xff, 0x75, 0x28,
};
// Render-side exit: right before the paging loop asks for the full list size,
// the code loads the container from [rsp+0x38] with a five-byte lea. Replacing
// that single instruction with a jump changes no register, no stack slot and no
// flags that anything after it reads, so the probe is purely observational.
constexpr std::size_t kNewExitSite = 0x0113c98f;
constexpr std::size_t kNewExitReturn = kNewExitSite + 5;
constexpr std::array<unsigned char, 5> kNewExitBytes{
    0x48, 0x8d, 0x4c, 0x24, 0x38,
};
constexpr std::size_t kPageBlock = 0x00f18ac0;
constexpr std::size_t kCountCallOffset = 3;
constexpr std::size_t kInputState = 0x00f9a2a0;
constexpr std::size_t kAssignWide = 0x00e31780;
constexpr std::size_t kBuildSyllables = 0x00a91b60;
constexpr std::size_t kMakePhrase = 0x00e67420;
constexpr std::size_t kInsertCandidate = 0x01052810;
constexpr std::size_t kCandidateCount = 0x01053fc0;
constexpr std::size_t kCurrentPage = 0x378;
constexpr std::size_t kRankedResult = 0x3a0;
constexpr std::size_t kPageSize = 0x6a0;
constexpr std::size_t kSkipCommonPhrases = 0xc41;
constexpr std::size_t kMaxCandidates = 9;
// After both native ranking branches converge, the paging loop asks for the
// full list size before copying each entry. This call fits in one aligned
// eight-byte block, and only its displacement changes.
constexpr std::array<unsigned char, 8> kPageBlockBytes{
    0x48, 0x8b, 0xce, 0xe8, 0xf8, 0xb4, 0x13, 0x00,
};
// "mov rcx,rsi; call rel32" without the displacement. The displacement
// changes between builds and after another copy of the hook patches it, so
// only the opcode prefix is matched and the target is validated separately.
constexpr std::array<unsigned char, 4> kPageBlockPrefix{0x48, 0x8b, 0xce, 0xe8};
// The paging block is followed by "cmp eax,esi; jae short" and a second
// "mov rcx,rsi; call" (the page fetch). Requiring this suffix rejects the
// other, unrelated "mov rcx,rsi; call size" sites in the same binary.
constexpr std::array<unsigned char, 3> kPageBlockSuffix{0x44, 0x3b, 0xf0};
constexpr std::size_t kPageBlockSuffixOffset = 8;

struct ImageLayout {
    std::size_t page_block = kPageBlock;
    std::size_t input_state = kInputState;
    std::size_t assign_wide = kAssignWide;
    std::size_t build_syllables = kBuildSyllables;
    std::size_t make_phrase = kMakePhrase;
    std::size_t insert_candidate = kInsertCandidate;
    std::size_t candidate_count = kCandidateCount;
    std::size_t ranked_result = kRankedResult;
    std::size_t current_page = kCurrentPage;
    std::size_t skip_common = kSkipCommonPhrases;
    std::size_t page_size = kPageSize;
    bool verified = false;
};

ImageLayout layout;
bool new_layout = false;

// These are views of the release MSVC layouts. Native routines allocate and
// free their own strings and vectors.
template<typename Char>
struct NativeString {
    union {
        Char local[16 / sizeof(Char)];
        const Char* heap;
    } storage{};
    std::size_t size = 0;
    std::size_t capacity = 16 / sizeof(Char) - 1;

    const Char* data() const {
        return capacity < 16 / sizeof(Char) ? storage.local : storage.heap;
    }
};

struct NativeSyllables {
    std::uint16_t* begin = nullptr;
    std::uint16_t* end = nullptr;
    std::uint16_t* limit = nullptr;
};

static_assert(sizeof(wchar_t) == 2);
static_assert(sizeof(NativeString<char>) == 32);
static_assert(sizeof(NativeString<wchar_t>) == 32);
static_assert(sizeof(NativeSyllables) == 24);

struct ServiceFunctions {
    const NativeString<char>* (*input_state)();
    void (*assign_wide)(NativeString<wchar_t>*, const wchar_t*, std::size_t);
    void (*build_syllables)(NativeSyllables*, const std::uint16_t*, const std::uint16_t*);
    void* (*make_phrase)(NativeString<wchar_t>*, NativeSyllables*, std::uint16_t,
                         const NativeString<char>*);
    void (*insert_candidate)(void*, unsigned int, void*);
    std::size_t (*candidate_count)(const void*);
};

ServiceFunctions native{};
std::atomic<DWORD> install_result{ERROR_IO_PENDING};
std::mutex install_mutex;
std::mutex table_mutex;
CodeTable table;
UnifiedIndex unified;
std::wstring table_path;
std::wstring unified_path;
std::wstring aux_path;
std::wstring debug_path;
std::wstring log_path;
std::wstring diag_path;
std::wstring diag_flag_path;
bool diag_enabled = false;
unsigned int diag_writes = 0;
WIN32_FILE_ATTRIBUTE_DATA loaded_attributes{};
bool table_loaded = false;
bool unified_loaded = false;
bool aux_loaded = false;
std::mutex unified_mutex;
std::mutex aux_mutex;
std::map<wchar_t, std::string> aux_chars;

std::wstring ToWide(const std::string& text);

void Diag(const char* format, ...) {
    if (diag_path.empty() || diag_flag_path.empty()) {
        return;
    }
    // The flag is re-read once a second so diagnostics can be switched on or off
    // in the middle of a session. Tying it to Initialize forced a service
    // restart, which reset the very state that needed to be observed.
    {
        static DWORD last_check = 0;
        const DWORD now = GetTickCount();
        if (now - last_check >= 1000) {
            last_check = now;
            diag_enabled =
                GetFileAttributesW(diag_flag_path.c_str()) != INVALID_FILE_ATTRIBUTES;
        }
    }
    if (!diag_enabled) {
        return;
    }
    if ((diag_writes++ % 256) == 0) {
        WIN32_FILE_ATTRIBUTE_DATA attributes{};
        if (GetFileAttributesExW(diag_path.c_str(), GetFileExInfoStandard, &attributes) &&
            attributes.nFileSizeHigh == 0 && attributes.nFileSizeLow > 4u * 1024u * 1024u) {
            MoveFileExW(diag_path.c_str(), (diag_path + L".1").c_str(),
                        MOVEFILE_REPLACE_EXISTING);
        }
    }
    SYSTEMTIME now{};
    GetLocalTime(&now);
    char line[1024];
    int used = std::snprintf(line, sizeof(line), "%04d-%02d-%02d %02d:%02d:%02d.%03d [%lu %lu] ",
                             now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute,
                             now.wSecond, now.wMilliseconds, GetCurrentProcessId(),
                             GetCurrentThreadId());
    if (used < 0 || used >= static_cast<int>(sizeof(line))) {
        return;
    }
    va_list args;
    va_start(args, format);
    std::vsnprintf(line + used, sizeof(line) - used, format, args);
    va_end(args);
    const std::size_t length = std::strlen(line);
    HANDLE file = CreateFileW(diag_path.c_str(), FILE_APPEND_DATA,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(file, line, static_cast<DWORD>(length), &written, nullptr);
        WriteFile(file, "\r\n", 2, &written, nullptr);
        CloseHandle(file);
    }
}

void EnsureAuxLoaded() {
    std::lock_guard<std::mutex> lock(aux_mutex);
    if (aux_loaded) {
        return;
    }
    aux_loaded = true;
    std::ifstream input{std::filesystem::path(aux_path)};
    if (!input) {
        return;
    }
    std::string line;
    bool first = true;
    while (std::getline(input, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (first) {
            first = false;
            if (line.rfind("char\t", 0) == 0) {
                continue;
            }
        }
        const auto tab = line.find('\t');
        if (tab == std::string::npos) {
            continue;
        }
        const std::wstring character = ToWide(line.substr(0, tab));
        if (!character.empty()) {
            aux_chars[character[0]] = line.substr(tab + 1);
        }
    }
}

bool TextHasAux(const std::string& text, char aux) {
    EnsureAuxLoaded();
    std::lock_guard<std::mutex> lock(aux_mutex);
    const std::wstring wide = ToWide(text);
    for (const wchar_t character : wide) {
        const auto it = aux_chars.find(character);
        if (it != aux_chars.end() && it->second.find(aux) != std::string::npos) {
            return true;
        }
    }
    return false;
}

void Trace(const char* message, std::size_t count, bool initialization = false) {
    if (!initialization && GetFileAttributesW(debug_path.c_str()) == INVALID_FILE_ATTRIBUTES) {
        return;
    }
    HANDLE file = CreateFileW(log_path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file != INVALID_HANDLE_VALUE) {
        char line[192];
        const int length = std::snprintf(line, sizeof(line), "[%lu] service %s %s=%zu\r\n",
            GetCurrentProcessId(), message, initialization ? "win32" : "count", count);
        if (length > 0 && length < static_cast<int>(sizeof(line))) {
            DWORD written;
            WriteFile(file, line, static_cast<DWORD>(length), &written, nullptr);
        }
        CloseHandle(file);
    }
}

void LogDetail(const char* prefix, const char* value) {
    if (debug_path.empty()) {
        return;
    }
    static const bool enabled =
        GetFileAttributesW(debug_path.c_str()) != INVALID_FILE_ATTRIBUTES;
    if (!enabled) {
        return;
    }
    HANDLE file = CreateFileW(log_path.c_str(), FILE_APPEND_DATA,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                              OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return;
    }
    DWORD written;
    WriteFile(file, prefix, static_cast<DWORD>(std::strlen(prefix)), &written, nullptr);
    WriteFile(file, value, static_cast<DWORD>(std::strlen(value)), &written, nullptr);
    WriteFile(file, "\r\n", 2, &written, nullptr);
    CloseHandle(file);
}

DWORD LogInit(const char* stage, DWORD error) {
    Trace(stage, error, true);
    return error;
}

std::vector<std::string> LookupSimple(const std::string& code, std::size_t limit) {
    std::lock_guard<std::mutex> lock(table_mutex);
    if (!table_loaded) {
        if (!table.Load(table_path)) {
            return {};
        }
        table_loaded = true;
        Trace("table entries", table.size());
    }
    return table.Matches(code, limit);
}

std::vector<UnifiedEntry> LookupUnified(const std::string& code) {
    std::lock_guard<std::mutex> lock(unified_mutex);
    if (!unified_loaded) {
        unified_loaded = true;
        if (GetFileAttributesW(unified_path.c_str()) == INVALID_FILE_ATTRIBUTES) {
            return {};
        }
        if (!unified.Load(unified_path)) {
            Trace("unified index load failed", 0, true);
        }
    }
    if (!unified.loaded() || code.empty()) {
        return {};
    }
    return unified.Lookup(code);
}

std::size_t Utf8Length(const std::string& text) {
    std::size_t count = 0;
    for (const unsigned char c : text) {
        if ((c & 0xc0) != 0x80) {
            ++count;
        }
    }
    return count;
}

struct Match {
    std::string text;
    std::uint8_t source = 0;
    std::uint16_t char_len = 0;
    std::uint32_t rank = 0;
};

thread_local bool in_prepend = false;
thread_local std::string last_trace_code;
thread_local void* last_result = nullptr;
thread_local std::string last_code;
thread_local std::size_t last_insert_index = 0;
thread_local void* last_first_candidate = nullptr;
std::string native_cache_code;
std::vector<std::string> native_cache_words;
std::mutex native_cache_mutex;

void AddUnique(std::vector<Match>& matches, const std::string& text, std::uint8_t source,
               std::uint16_t char_len, std::uint32_t rank) {
    if (text.empty()) {
        return;
    }
    for (const auto& match : matches) {
        if (match.text == text) {
            return;
        }
    }
    matches.push_back(Match{text, source, char_len, rank});
}

// Split a long code into two complete double-pinyin words and glue them into
// one phrase. "ksgeyihz" has no table entry, but "ksge" (空格) plus "yihz"
// (以后) should surface "空格以后" ahead of doubao's own guess.
std::vector<Match> BuildCompounds(const std::string& code) {
    struct Combo {
        std::string text;
        std::uint32_t rank;
        std::uint16_t char_len;
    };
    std::vector<Combo> combos;
    for (std::size_t split = 2; split + 2 <= code.size(); ++split) {
        const std::string left_code = code.substr(0, split);
        const std::string right_code = code.substr(split);
        const auto left = LookupUnified(left_code);
        if (left.empty()) {
            continue;
        }
        const auto right = LookupUnified(right_code);
        if (right.empty()) {
            continue;
        }

        // Require a complete double-pinyin spelling: two keys per character.
        // This rejects three-key abbreviations such as "zys" (总预算), so
        // "zysmm" does not become "总预算么么".
        const UnifiedEntry* left_word = nullptr;
        for (const auto& entry : left) {
            if (!entry.word.empty() && entry.char_len * 2 == left_code.size()) {
                left_word = &entry;
                break;
            }
        }
        const UnifiedEntry* right_word = nullptr;
        for (const auto& entry : right) {
            if (!entry.word.empty() && entry.char_len * 2 == right_code.size()) {
                right_word = &entry;
                break;
            }
        }
        if (!left_word || !right_word) {
            continue;
        }
        const std::uint16_t total_chars =
            static_cast<std::uint16_t>(left_word->char_len + right_word->char_len);
        if (total_chars > 8) {
            continue;
        }

        const std::string text = left_word->word + right_word->word;
        const bool duplicate = std::any_of(combos.begin(), combos.end(),
            [&text](const Combo& combo) { return combo.text == text; });
        if (!duplicate) {
            combos.push_back(Combo{text, left_word->rank + right_word->rank, total_chars});
        }
    }
    std::sort(combos.begin(), combos.end(),
              [](const Combo& a, const Combo& b) { return a.rank < b.rank; });

    std::vector<Match> matches;
    for (const auto& combo : combos) {
        if (matches.size() >= 3) {
            break;
        }
        matches.push_back(Match{combo.text, 0, combo.char_len, combo.rank});
    }
    return matches;
}

std::vector<Match> BuildMatches(const std::string& code, std::size_t limit, bool single_char) {
    std::vector<Match> matches;
    bool aux_mode = false;

    auto add_simple = [&](const std::string& table_code) {
        for (const auto& text : LookupSimple(table_code, limit)) {
            AddUnique(matches, text, 0, static_cast<std::uint16_t>(Utf8Length(text)), 0);
        }
    };

    if (code.size() == 5) {
        // Auxiliary selection is only for two-character words: four keys of
        // complete double pinyin plus one auxiliary letter, five keys total.
        // "uiuic" is uiui + c (试试); "zysmm" is not a two-character word and
        // must not fall back to anything.
        const char aux = code[4];
        const std::string base_code = code.substr(0, 4);
        const std::string native_base = doubao_table::MapAliasCode(base_code);
        {
            char detail[160];
            const auto simple = LookupSimple(base_code, 32);
            std::snprintf(detail, sizeof(detail), "aux=%c base=%s simple=%zu",
                          aux, base_code.c_str(), simple.size());
            LogDetail("auxmode ", detail);
            for (const auto& text : simple) {
                char line[96];
                std::snprintf(line, sizeof(line), "  %s has=%d", text.c_str(),
                              TextHasAux(text, aux) ? 1 : 0);
                LogDetail("auxcand ", line);
            }
        }
        for (const auto& text : LookupSimple(base_code, limit)) {
            if (TextHasAux(text, aux)) {
                AddUnique(matches, text, 0, static_cast<std::uint16_t>(Utf8Length(text)), 0);
                aux_mode = true;
            }
        }
        const auto base = LookupUnified(native_base);
        std::vector<std::string> allowed;
        for (const auto& entry : base) {
            if (entry.char_len == 2 && (entry.aux_mask & (1u << (aux - 'a'))) != 0) {
                allowed.push_back(entry.word);
            }
        }
        if (!allowed.empty()) {
            for (const auto& text : LookupSimple(base_code, limit)) {
                if (std::find(allowed.begin(), allowed.end(), text) != allowed.end()) {
                    AddUnique(matches, text, 0, static_cast<std::uint16_t>(Utf8Length(text)), 0);
                }
            }
            for (const auto& entry : base) {
                if (entry.char_len != 2) {
                    continue;
                }
                if ((entry.aux_mask & (1u << (aux - 'a'))) == 0) {
                    continue;
                }
                AddUnique(matches, entry.word, entry.source, entry.char_len, entry.rank);
            }
            aux_mode = true;
        }
        std::vector<std::string> cached_native;
        {
            std::lock_guard<std::mutex> lock(native_cache_mutex);
            if (native_cache_code == native_base) {
                cached_native = native_cache_words;
            }
        }
        if (!cached_native.empty()) {
            std::uint32_t rank = 1000;
            std::size_t native_aux_matches = 0;
            for (const auto& text : cached_native) {
                if (TextHasAux(text, aux)) {
                    AddUnique(matches, text, 2,
                              static_cast<std::uint16_t>(Utf8Length(text)), rank++);
                    ++native_aux_matches;
                }
            }
            char detail[96];
            std::snprintf(detail, sizeof(detail), "base=%s native_base=%s cached=%zu matched=%zu",
                          base_code.c_str(), native_base.c_str(), cached_native.size(),
                          native_aux_matches);
            LogDetail("native aux ", detail);
        }
    } else {
        add_simple(code);
    }

    if (single_char && code.size() == 4) {
        matches.erase(
            std::remove_if(matches.begin(), matches.end(), [](const Match& match) {
                return match.source <= 1 && match.char_len > 1;
            }),
            matches.end());
    }
    if (matches.size() > limit) {
        matches.resize(limit);
    }
    if (code != last_trace_code) {
        Trace(aux_mode ? "aux matches" : "simple matches", matches.size());
        last_trace_code = code;
    }
    return matches;
}

std::string LookupCode(const NativeString<char>& raw) {
    // The native common-phrase constructor stores at most 128 code bytes.
    if (raw.size == 0 || raw.size > 128 || raw.size > raw.capacity || !raw.data()) {
        return {};
    }
    std::string code;
    code.reserve(raw.size);
    for (std::size_t i = 0; i < raw.size; ++i) {
        char c = raw.data()[i];
        if (c == '\'') {
            continue;
        }
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
        if (c < 'a' || c > 'z') {
            return {};
        }
        code.push_back(c);
    }
    return code;
}

std::wstring ToWide(const std::string& text) {
    if (text.empty() || text.size() > INT_MAX / sizeof(wchar_t) ||
        text.find('\0') != std::string::npos) {
        return {};
    }
    const int bytes = static_cast<int>(text.size());
    const int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), bytes,
                                           nullptr, 0);
    if (length <= 0) {
        return {};
    }
    std::wstring wide(static_cast<std::size_t>(length), L'\0');
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), bytes, wide.data(), length)) {
        return {};
    }
    return wide;
}

std::string CandidateTextUtf8(void* candidate) {
    if (!candidate) {
        return {};
    }
    auto* bytes = static_cast<unsigned char*>(candidate);
    const wchar_t* text = nullptr;
    std::size_t length = 0;
    if (auto* heap_text = *reinterpret_cast<const wchar_t* const*>(bytes + 0x198)) {
        text = heap_text;
        length = *reinterpret_cast<const std::uint32_t*>(bytes + 0x248);
    } else {
        text = reinterpret_cast<const wchar_t*>(bytes + 0x98);
        length = *reinterpret_cast<const std::size_t*>(bytes + 0x90);
    }
    if (!text || length == 0 || length > 256) {
        return {};
    }
    const int needed = WideCharToMultiByte(CP_UTF8, 0, text, static_cast<int>(length),
                                           nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string output(static_cast<std::size_t>(needed), '\0');
    if (!WideCharToMultiByte(CP_UTF8, 0, text, static_cast<int>(length), output.data(),
                             needed, nullptr, nullptr)) {
        return {};
    }
    return output;
}

void PrependCodeTable(const unsigned char* engine, void* result) {
    ControlView control;
    if (!control || !control.insert_enabled()) {
        Diag("skip control present=%d insert=%d", control ? 1 : 0,
             control ? static_cast<int>(control.insert_enabled()) : -1);
        LogDetail("prepend skip ", control ? "insert_off" : "no_control");
        return;
    }
    if (!layout.verified) {
        // Offsets are unconfirmed for this build; refuse to write candidates
        // rather than corrupt the engine.
        Diag("skip layout");
        LogDetail("prepend skip ", "layout");
        return;
    }
    // The client translates 小鹤 keys into full pinyin for doubao, so the
    // engine's own composition is no longer the user's code. Match simple-he
    // against the raw keystrokes the client publishes instead.
    const std::string raw_keys = control.raw_keys();
    // The new build hooks a site inside the engine's candidate builder. Calling
    // input_state() there re-enters the engine while it is still assembling the
    // candidate list and deadlocks ImeService, which makes the client appear
    // unable to type at all. The loader publishes the raw keystrokes before the
    // key reaches the service, so the new path must use that buffer only.
    std::string code = raw_keys;
    std::size_t raw_size = 0;
    NativeString<char> local_raw;
    const NativeString<char>* raw = nullptr;
    if (!new_layout) {
        raw = native.input_state();
        raw_size = raw->size;
        if (code.empty()) {
            code = LookupCode(*raw);
        }
    } else if (!code.empty()) {
        local_raw.size = code.size();
        if (code.size() < 16) {
            std::memcpy(local_raw.storage.local, code.data(), code.size());
        } else {
            local_raw.storage.heap = code.data();
            local_raw.capacity = code.size();
        }
        raw = &local_raw;
    }
    if (code.empty()) {
        if (new_layout) {
            Diag("skip no_raw insert=%d single=%d fgpid=%ld",
                 static_cast<int>(control.insert_enabled()),
                 static_cast<int>(control.single_char()), control.foreground_pid());
            LogDetail("prepend skip ", "no_raw");
        }
        return;
    }
    struct CandidateReadyGuard {
        ControlView& control;
        std::string code;
        LONG sequence;
        ~CandidateReadyGuard() {
            control.SetCandidateReady(code, sequence);
        }
    } candidate_ready{control, code, control.raw_seq()};
    // After ;/' selection doubao keeps the previous selected index for the
    // next composition. Inserting at index 0 then makes space commit the
    // second native candidate (j;w -> "为我"). Let the first composition after
    // a selection use doubao's native list so the index resets, then resume
    // inserting for subsequent codes.
    if (control.skip_next()) {
        control.ClearSkipNext();
    }
    // The client-side candidate hook resets the selected index for a new
    // composition, so simple-he candidates can stay at position 0.
    const bool after_selection = false;
    Diag("code=%s raw=%zu result=%p insert=%d single=%d fgpid=%ld",
         code.c_str(), raw_size, result, static_cast<int>(control.insert_enabled()),
         static_cast<int>(control.single_char()), control.foreground_pid());
    LogDetail("code=", code.c_str());

    unsigned int page_size;
    std::memcpy(&page_size, engine + layout.page_size, sizeof(page_size));
    if (page_size == 0 || page_size > 64) {
        page_size = 9;
    }
    std::size_t limit = kMaxCandidates;
    // Short codes are typed in rapid succession. Building and inserting a
    // full page of table candidates for one or two keys delays the candidate
    // list enough that a following ;/' can miss the second/third item. Keep
    // the short-code prefix small; four-code words still use the full page.
    if (code.size() < 4) {
        limit = 3;
    }
    if (page_size > 1 && native.candidate_count(result) != 0) {
        limit = std::min(limit, static_cast<std::size_t>(page_size - 1));
    }

    const std::size_t native_count = native.candidate_count(result);
    void** native_begin = nullptr;
    if (native_count != 0) {
        native_begin = *reinterpret_cast<void***>(static_cast<unsigned char*>(result) + 8);
    }
    if (code.size() == 4) {
        // Doubao receives the mapped sound while the simple-he block still
        // matches the user's raw keystrokes.
        const std::string native_code = doubao_table::MapAliasCode(code);
        std::vector<std::string> cached_words;
        if (native_begin) {
            const std::size_t cache_limit = std::min<std::size_t>(native_count, 128);
            cached_words.reserve(cache_limit);
            for (std::size_t index = 0; index < cache_limit; ++index) {
                const std::string text = CandidateTextUtf8(native_begin[index]);
                if (Utf8Length(text) == 2) {
                    cached_words.push_back(text);
                }
            }
        }
        {
            std::lock_guard<std::mutex> lock(native_cache_mutex);
            native_cache_code = native_code;
            native_cache_words = std::move(cached_words);
        }
        control.SetCacheReady(native_code, control.active_seq());
        Diag("cache code=%s native_code=%s native=%zu cached=%zu seq=%ld",
             code.c_str(), native_code.c_str(), native_count, native_cache_words.size(),
             control.active_seq());
        char detail[96];
        std::snprintf(detail, sizeof(detail), "code=%s native_code=%s native=%zu cached=%zu tid=%lu",
                      code.c_str(), native_code.c_str(), native_count,
                      native_cache_words.size(), GetCurrentThreadId());
        LogDetail("native cache ", detail);
    }
    auto matches = BuildMatches(code, limit, control.single_char() != 0);
    if (matches.empty()) {
        Diag("skip no_match code=%s limit=%zu native=%zu", code.c_str(), limit,
             native_count);
        return;
    }
    Diag("match code=%s n=%zu first=%s native=%zu limit=%zu native_first=%s",
         code.c_str(), matches.size(), matches.front().text.c_str(), native_count,
         limit, native_begin ? CandidateTextUtf8(native_begin[0]).c_str() : "");
    const bool placeholder_first = matches.front().text == "①" &&
                                   code.size() == 4 && code != "ofyu";
    const bool single_char_four = control.single_char() != 0 && code.size() == 4;
    const std::size_t expected_index =
        (native_count != 0 && (placeholder_first || single_char_four)) ? 1 : 0;
    if (last_result == result && last_code == code && last_first_candidate &&
        native_begin && native_count > last_insert_index &&
        native_begin[last_insert_index] == last_first_candidate) {
        Diag("skip dedup code=%s native=%zu index=%zu", code.c_str(), native_count,
             last_insert_index);
        control.SetCommitWord(matches.front().text);
            return;
    }

    std::size_t insert_index = 0;
    std::string commit_word = matches.front().text;
    if (native_count != 0) {
        const std::string native_first = CandidateTextUtf8(native_begin[0]);
        if (!native_first.empty() && (placeholder_first || single_char_four || after_selection)) {
            insert_index = 1;
            if (!after_selection) {
                commit_word = native_first;
                if (placeholder_first) {
                    matches.erase(matches.begin());
                }
            }
        }
    }

    // Simple-he candidates are always inserted as a block so the candidate
    // list looks uniform: either every simple-he entry carries doubao's
    // external-candidate badge, or none of them appear at all.
    const std::size_t match_start = 0;

    if (matches.empty()) {
        Diag("skip empty_after_placeholder code=%s", code.c_str());
        control.SetCommitWord(commit_word);
        return;
    }

    struct PrependGuard {
        explicit PrependGuard(bool& flag) : flag_(flag) { flag_ = true; }
        ~PrependGuard() { flag_ = false; }
        bool& flag_;
    } guard(in_prepend);

    const std::size_t code_length = raw_size != 0 ? raw_size : code.size();
    const auto consumed = static_cast<std::uint16_t>(code_length);
    control.SetCommitWord(commit_word);
    unsigned int index = static_cast<unsigned int>(insert_index);
    last_first_candidate = nullptr;

    auto syllables_for = [&]() {
        return std::vector<std::uint16_t>(1, consumed);
    };

    for (std::size_t match_index = match_start; match_index < matches.size(); ++match_index) {
        const auto& match = matches[match_index];
        const std::wstring wide = ToWide(match.text);
        if (wide.empty()) {
            continue;
        }
        NativeString<wchar_t> phrase;
        native.assign_wide(&phrase, wide.data(), wide.size());
        NativeSyllables syllables;
        const auto list = syllables_for();
        native.build_syllables(&syllables, list.data(), list.data() + list.size());
        // The constructor consumes phrase and syllables. Its candidate is
        // inserted into the same result used for both paging and selection.
        void* candidate = native.make_phrase(&phrase, &syllables, 0, raw);
        if (candidate) {
            native.insert_candidate(result, index++, candidate);
            if (!last_first_candidate) {
                last_result = result;
                last_code = code;
                last_insert_index = insert_index;
                last_first_candidate = candidate;
            }
        }
    }
    if (index != 0) {
        control.AddServiceInsert(static_cast<LONG>(index));
        control.MarkInsert();
        Diag("insert code=%s count=%u total=%zu first_after=%s", code.c_str(), index,
             native.candidate_count(result),
             native_begin ? CandidateTextUtf8(native_begin[0]).c_str() : "");
        Trace("native candidates prepended", index);
        char detail[96];
        std::snprintf(detail, sizeof(detail), "insert=%u first=%s total=%zu",
                      index, matches.front().text.c_str(),
                      native.candidate_count(result));
        LogDetail("prepend done ", detail);
    }
}

std::size_t CountAndPrepend(void* result, const unsigned char* engine) {
    if (in_prepend) {
        return native.candidate_count(result);
    }
    if (result == engine + layout.ranked_result) {
        PrependCodeTable(engine, result);
    }
    return native.candidate_count(result);
}

bool IsSupportedImage(const unsigned char* image) {
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(image);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(image + dos->e_lfanew);
    return nt->Signature == IMAGE_NT_SIGNATURE &&
           nt->FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64;
}

struct SectionSpan {
    const unsigned char* begin = nullptr;
    const unsigned char* end = nullptr;
};

SectionSpan ExecutableSection(const unsigned char* image) {
    SectionSpan span;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(image);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(image + dos->e_lfanew);
    const auto* section = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const bool executable = (section[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        if (executable && section[i].Misc.VirtualSize > 0x10000) {
            span.begin = image + section[i].VirtualAddress;
            span.end = span.begin + section[i].Misc.VirtualSize;
            break;
        }
    }
    return span;
}

const unsigned char* FindBytes(const SectionSpan& span,
                               const unsigned char* needle, std::size_t length) {
    if (!span.begin || !span.end || length == 0) {
        return nullptr;
    }
    const auto* limit = span.end - length;
    for (const auto* cursor = span.begin; cursor <= limit; ++cursor) {
        if (*cursor == needle[0] && std::memcmp(cursor, needle, length) == 0) {
            return cursor;
        }
    }
    return nullptr;
}

bool IsFunctionStart(const unsigned char* image, const unsigned char* address) {
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(image);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(image + dos->e_lfanew);
    const auto* section = IMAGE_FIRST_SECTION(nt);
    for (WORD index = 0; index < nt->FileHeader.NumberOfSections; ++index) {
        if (std::memcmp(section[index].Name, ".pdata", 7) != 0) {
            continue;
        }
        struct RuntimeFunction {
            DWORD begin;
            DWORD end;
            DWORD unwind;
        };
        const auto* begin = reinterpret_cast<const RuntimeFunction*>(
            image + section[index].VirtualAddress);
        const std::size_t count = section[index].Misc.VirtualSize / sizeof(RuntimeFunction);
        const auto rva = static_cast<DWORD>(address - image);
        std::size_t low = 0;
        std::size_t high = count;
        while (low < high) {
            const std::size_t middle = low + (high - low) / 2;
            if (begin[middle].begin < rva) {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        return low < count && begin[low].begin == rva;
    }
    return false;
}

struct FunctionPattern {
    std::size_t* slot;
    std::size_t expected;
    const unsigned char* bytes;
    std::size_t length;
};

const unsigned char kInputStateBytes[] = {
    0x48, 0x83, 0xec, 0x28, 0x65, 0x48, 0x8b, 0x04, 0x25, 0x58, 0x00, 0x00, 0x00,
};
const unsigned char kAssignWideBytes[] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x6c, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18,
    0x57, 0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b, 0x71, 0x18,
};
const unsigned char kBuildSyllablesBytes[] = {
    0x48, 0x89, 0x4c, 0x24, 0x08, 0x41, 0x56, 0x48, 0x83, 0xec, 0x30,
    0x48, 0xc7, 0x44, 0x24, 0x20, 0xfe, 0xff, 0xff, 0xff,
};
const unsigned char kMakePhraseBytes[] = {
    0x40, 0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x56, 0x41, 0x57,
    0x48, 0x83, 0xec, 0x50, 0x48, 0xc7, 0x44, 0x24, 0x30, 0xfe, 0xff, 0xff, 0xff,
};
const unsigned char kInsertCandidateBytes[] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x4c, 0x89, 0x44, 0x24, 0x18, 0x57,
    0x48, 0x83, 0xec, 0x20, 0x48, 0x8b, 0x41, 0x08,
};

bool ResolveLayout(const unsigned char* image) {
    const SectionSpan span = ExecutableSection(image);
    if (!span.begin) {
        return false;
    }
    if (new_layout) {
        if (image + kNewHookSite + kNewHookBytes.size() > span.end ||
            std::memcmp(image + kNewHookSite, kNewHookBytes.data(), kNewHookBytes.size()) != 0) {
            Trace("new hook site unresolved", 0, true);
            return false;
        }
        layout.verified = true;
    }
    if (!new_layout) {
    const unsigned char count_probe[] = {0x48, 0x8b, 0x41, 0x10, 0x48, 0x2b, 0x41, 0x08};

    // Locate the paging block by its opcode prefix and accept it only when the
    // call target really is the CandidateUnique size helper. This also works
    // when another build of this hook has already rewritten the displacement.
    const auto* cursor = span.begin;
    while (cursor && cursor + 8 <= span.end) {
        const auto* block = FindBytes(
            SectionSpan{cursor, span.end}, kPageBlockPrefix.data(), kPageBlockPrefix.size());
        if (!block) {
            break;
        }
        std::int32_t displacement = 0;
        std::memcpy(&displacement, block + kCountCallOffset + 1, sizeof(displacement));
        const auto* call_target = block + kCountCallOffset + 5 + displacement;
        const bool inside = call_target > span.begin && call_target + sizeof(count_probe) <= span.end;
        const bool suffix_ok =
            block + kPageBlockSuffixOffset + kPageBlockSuffix.size() <= span.end &&
            std::memcmp(block + kPageBlockSuffixOffset, kPageBlockSuffix.data(),
                        kPageBlockSuffix.size()) == 0;
        if (inside && suffix_ok &&
            std::memcmp(call_target, count_probe, sizeof(count_probe)) == 0) {
            layout.page_block = static_cast<std::size_t>(block - image);
            layout.candidate_count = static_cast<std::size_t>(call_target - image);
            layout.verified = true;
            break;
        }
        cursor = block + 1;
    }
    if (!layout.verified) {
        Trace("layout page block unresolved", 0, true);
    }

    // Reject a wrong page block: the real one sits inside the same function
    // that also references the ranked-result container.
    if (layout.verified && layout.page_block != kPageBlock) {
        const unsigned char count_probe[] = {0x48, 0x8b, 0x41, 0x10, 0x48, 0x2b, 0x41, 0x08};
        const auto* target = image + layout.candidate_count;
        const bool count_ok =
            target + sizeof(count_probe) <= span.end &&
            std::memcmp(target, count_probe, sizeof(count_probe)) == 0;
        if (!count_ok) {
            layout.verified = false;
        }
    }
    }
    const FunctionPattern patterns[] = {
        {&layout.input_state, layout.input_state, kInputStateBytes, sizeof(kInputStateBytes)},
        {&layout.assign_wide, layout.assign_wide, kAssignWideBytes, sizeof(kAssignWideBytes)},
        {&layout.build_syllables, layout.build_syllables, kBuildSyllablesBytes,
         sizeof(kBuildSyllablesBytes)},
        {&layout.make_phrase, layout.make_phrase, kMakePhraseBytes, sizeof(kMakePhraseBytes)},
        {&layout.insert_candidate, layout.insert_candidate, kInsertCandidateBytes,
         sizeof(kInsertCandidateBytes)},
    };
    for (std::size_t index = 0; index < ARRAYSIZE(patterns); ++index) {
        const auto& pattern = patterns[index];
        const auto* expected = image + pattern.expected;
        if (expected + pattern.length <= span.end &&
            std::memcmp(expected, pattern.bytes, pattern.length) == 0) {
            continue;
        }
        const unsigned char* found = nullptr;
        int matches = 0;
        const auto* limit = span.end - pattern.length;
        for (const auto* cursor = span.begin; cursor <= limit; ++cursor) {
            if (std::memcmp(cursor, pattern.bytes, pattern.length) == 0 &&
                IsFunctionStart(image, cursor)) {
                found = cursor;
                ++matches;
            }
        }
        if (matches != 1) {
            Trace("native function unresolved", index, true);
            return false;
        }
        *pattern.slot = static_cast<std::size_t>(found - image);
        Trace("native function resolved", index, true);
    }
    if (!new_layout) {
        Trace("layout page block", layout.page_block, true);
        Trace("layout candidate count", layout.candidate_count, true);
    }
    return true;
}

void* AllocateRelay(const unsigned char* return_address, DWORD& error) {
    SYSTEM_INFO system;
    GetSystemInfo(&system);
    const auto ip = reinterpret_cast<std::uintptr_t>(return_address);
    const auto granularity = static_cast<std::uintptr_t>(system.dwAllocationGranularity);
    constexpr auto distance = static_cast<std::uintptr_t>(INT32_MAX);
    const auto bottom = reinterpret_cast<std::uintptr_t>(system.lpMinimumApplicationAddress);
    auto cursor = ip > distance ? std::max(bottom, ip - distance) : bottom;
    const auto top = std::min(ip + distance,
        reinterpret_cast<std::uintptr_t>(system.lpMaximumApplicationAddress));
    const auto page_size = system.dwPageSize;

    MEMORY_BASIC_INFORMATION region;
    error = ERROR_NOT_ENOUGH_MEMORY;
    while (cursor < top) {
        if (!VirtualQuery(reinterpret_cast<void*>(cursor), &region, sizeof(region))) {
            error = LogInit("VirtualQuery relay", GetLastError());
            break;
        }
        const auto end = reinterpret_cast<std::uintptr_t>(region.BaseAddress) + region.RegionSize;
        const auto aligned = (cursor + granularity - 1) & ~(granularity - 1);
        if (region.State == MEM_FREE && aligned < top && aligned < end && end - aligned >= page_size) {
            if (void* page = VirtualAlloc(reinterpret_cast<void*>(aligned), page_size,
                                          MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)) {
                return page;
            }
            error = GetLastError();
        }
        cursor = end;
    }
    return nullptr;
}

bool ExchangeCallBlock(unsigned char* block, const std::array<unsigned char, 8>& replacement) {
    LONG64 expected;
    LONG64 desired;
    // Accept a block that was already patched by an earlier copy of the hook:
    // only the call displacement differs.
    std::memcpy(&expected, block, sizeof(expected));
    for (std::size_t i = 0; i < kPageBlockPrefix.size(); ++i) {
        if (block[i] != kPageBlockPrefix[i]) {
            return false;
        }
    }
    std::memcpy(&desired, replacement.data(), sizeof(desired));
    return InterlockedCompareExchange64(reinterpret_cast<volatile LONG64*>(block),
                                        desired, expected) == expected;
}

bool ProbeReadable(const void* pointer, std::size_t length) {
    const auto address = reinterpret_cast<std::uintptr_t>(pointer);
    if (address < 0x10000u) {
        return false;
    }
    MEMORY_BASIC_INFORMATION info{};
    if (VirtualQuery(pointer, &info, sizeof(info)) != sizeof(info)) {
        return false;
    }
    if (info.State != MEM_COMMIT) {
        return false;
    }
    if ((info.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) {
        return false;
    }
    const auto base = reinterpret_cast<std::uintptr_t>(info.BaseAddress);
    return address >= base && address + length <= base + info.RegionSize;
}

// Read-only probe of the engine's input state: raw bytes plus every pointer that
// lands on printable text, so the field holding the current code can be located
// by comparing a shuangpin run with a full-pinyin run.
void ProbeState(const unsigned char* engine, std::size_t code_length) {
    static unsigned char previous[0x2a0] = {};
    static bool has_previous = false;
    static unsigned int probes = 0;
    if (!engine || probes >= 60 || !diag_enabled) {
        return;
    }
    const unsigned char* base = engine + 0x100;
    if (!ProbeReadable(base, sizeof(previous))) {
        Diag("state unreadable %p", base);
        return;
    }
    ++probes;
    Diag("probe %u code=%zu first=%d engine=%p", probes, code_length, has_previous ? 0 : 1, engine);
    for (std::size_t row = 0; row < sizeof(previous); row += 16) {
        const unsigned char* p = base + row;
        bool changed = !has_previous;
        for (std::size_t index = 0; index < 16; ++index) {
            if (p[index] != previous[row + index]) {
                changed = true;
            }
        }
        if (!changed) {
            continue;
        }
        Diag("d %03zx %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x",
             row, p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[9], p[10], p[11],
             p[12], p[13], p[14], p[15]);
    }
    std::memcpy(previous, base, sizeof(previous));
    has_previous = true;
}

void PrependEngine(const unsigned char* engine, const unsigned char* state) {
    if (in_prepend) {
        Diag("skip reentry");
        return;
    }
    std::size_t code_length = 0;
    {
        // Recorded before any decision so a detour that runs but never inserts
        // is distinguishable from one that is never reached at all.
        ControlView counter;
        counter.AddServiceCall();
        counter.MarkCall();
        code_length = counter.raw_keys().size();
    }
    Diag("prepend engine=%p state=%p code=%zu", engine, state, code_length);
    // Only probe once a real syllable-length code is on the wire, so the twelve
    // slots are not burned by stray single letters.
    if (code_length >= 4) {
        ProbeState(engine, code_length);
    }
    PrependCodeTable(engine, const_cast<unsigned char*>(engine + layout.ranked_result));
}

DWORD InstallNewCall(HMODULE hook_module, unsigned char* image) {
    auto* site = image + kNewHookSite;
    DWORD error = ERROR_SUCCESS;
    void* relay = AllocateRelay(site + kNewHookBytes.size(), error);
    if (!relay) {
        return LogInit("AllocateRelay new hook", error);
    }

    std::vector<unsigned char> code;
    code.reserve(192);
    auto byte = [&](unsigned char value) { code.push_back(value); };
    auto bytes = [&](std::initializer_list<unsigned char> values) {
        code.insert(code.end(), values);
    };

    // Keep one frame pointer and no scratch register: the epilogue restores
    // rsp from rbp, so the relay cannot depend on a register that the hooked
    // function may be using.
    bytes({0x55, 0x48, 0x89, 0xe5});
    for (unsigned char reg : {0x50, 0x51, 0x52, 0x56, 0x57, 0x41, 0x50, 0x41, 0x51, 0x41, 0x53}) {
        byte(reg);
    }
    byte(0x9c);
    // Align for the C++ call, then reserve 0x20 bytes of shadow space plus six
    // 16-byte slots for the volatile XMM registers.
    bytes({0x48, 0x83, 0xe4, 0xf0});
    bytes({0x48, 0x81, 0xec, 0x80, 0x00, 0x00, 0x00});
    const unsigned char save_xmm[6][6] = {
        {0xf3, 0x0f, 0x7f, 0x44, 0x24}, {0xf3, 0x0f, 0x7f, 0x4c, 0x24},
        {0xf3, 0x0f, 0x7f, 0x54, 0x24}, {0xf3, 0x0f, 0x7f, 0x5c, 0x24},
        {0xf3, 0x0f, 0x7f, 0x64, 0x24}, {0xf3, 0x0f, 0x7f, 0x6c, 0x24},
    };
    for (int index = 0; index < 6; ++index) {
        code.insert(code.end(), save_xmm[index], save_xmm[index] + 5);
        byte(static_cast<unsigned char>(0x20 + index * 16));
    }
#ifndef DOUBAO_NO_PREPEND
      bytes({0x48, 0x89, 0xf9});
    // Pass the second argument (the engine's input state) along as well.
    bytes({0x48, 0x89, 0xf2});
    const auto destination = reinterpret_cast<std::intptr_t>(&PrependEngine);
    bytes({0x48, 0xb8});
    const auto* destination_bytes = reinterpret_cast<const unsigned char*>(&destination);
    code.insert(code.end(), destination_bytes, destination_bytes + sizeof(destination));
    bytes({0xff, 0xd0});
#endif
    const unsigned char load_xmm[6][6] = {
        {0xf3, 0x0f, 0x6f, 0x44, 0x24}, {0xf3, 0x0f, 0x6f, 0x4c, 0x24},
        {0xf3, 0x0f, 0x6f, 0x54, 0x24}, {0xf3, 0x0f, 0x6f, 0x5c, 0x24},
        {0xf3, 0x0f, 0x6f, 0x64, 0x24}, {0xf3, 0x0f, 0x6f, 0x6c, 0x24},
    };
    for (int index = 5; index >= 0; --index) {
        code.insert(code.end(), load_xmm[index], load_xmm[index] + 5);
        byte(static_cast<unsigned char>(0x20 + index * 16));
    }
    // push rbp and eight register pushes precede pushfq, so its slot is
    // rbp-0x48. Restoring rsp from rbp also drops the alignment padding.
    bytes({0x48, 0x8d, 0x65, 0xb8});
    byte(0x9d);
    for (unsigned char reg : {0x41, 0x5b, 0x41, 0x59, 0x41, 0x58, 0x5f, 0x5e, 0x5a, 0x59, 0x58}) {
        byte(reg);
    }
    byte(0x5d);
    // Replay the original test/jcc exactly so the following native branch
    // sees the same flags and registers as it would without the hook.
    code.insert(code.end(), kNewHookBytes.begin(), kNewHookBytes.end());
    bytes({0xff, 0x25, 0, 0, 0, 0});
    const auto return_address = reinterpret_cast<std::uintptr_t>(site + kNewHookBytes.size());
    const auto* return_bytes = reinterpret_cast<const unsigned char*>(&return_address);
    code.insert(code.end(), return_bytes, return_bytes + sizeof(return_address));
    std::memcpy(relay, code.data(), code.size());

    // The relay page is allocated PAGE_READWRITE. Without this it stays
    // non-executable and the first call from the patched site raises a DEP
    // violation that terminates ImeService.
    DWORD relay_protection;
    if (!VirtualProtect(relay, code.size(), PAGE_EXECUTE_READ, &relay_protection)) {
        error = LogInit("VirtualProtect new relay", GetLastError());
        VirtualFree(relay, 0, MEM_RELEASE);
        return error;
    }
    if (!FlushInstructionCache(GetCurrentProcess(), relay, code.size())) {
        LogInit("FlushInstructionCache new relay", GetLastError());
    }

    DWORD protection;
    if (!VirtualProtect(site, kNewHookBytes.size(), PAGE_EXECUTE_READWRITE, &protection)) {
        error = LogInit("VirtualProtect new hook", GetLastError());
        VirtualFree(relay, 0, MEM_RELEASE);
        return error;
    }
    HMODULE pinned;
    error = ERROR_SUCCESS;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                            reinterpret_cast<LPCWSTR>(hook_module), &pinned)) {
        error = LogInit("GetModuleHandleExW new pin", GetLastError());
    } else {
        const auto displacement = static_cast<std::int32_t>(
            reinterpret_cast<std::intptr_t>(relay) - reinterpret_cast<std::intptr_t>(site) - 5);
        std::array<unsigned char, kNewHookBytes.size()> patch{};
        // A jmp does not push a return address. The relay restores rsp and
        // replays the original five-byte instruction block itself.
        patch[0] = 0xe9;
        for (std::size_t index = 5; index < patch.size(); ++index) {
            patch[index] = 0x90;
        }
        std::memcpy(patch.data() + 1, &displacement, sizeof(displacement));
        std::memcpy(site, patch.data(), patch.size());
    }
    if (!VirtualProtect(site, kNewHookBytes.size(), protection, &protection)) {
        LogInit("VirtualProtect restore new hook", GetLastError());
    }
    if (error != ERROR_SUCCESS) {
        VirtualFree(relay, 0, MEM_RELEASE);
        return error;
    }
    if (!FlushInstructionCache(GetCurrentProcess(), site, kNewHookBytes.size())) {
        LogInit("FlushInstructionCache new hook", GetLastError());
    }
    return LogInit("candidate hook installed", ERROR_SUCCESS);
}

// Observational probe on the render-side candidate exit. The counter lives in
// the same relay page and is bumped with a single lock inc, so no register,
// stack slot or flag is touched before the original lea is replayed.
DWORD InstallExitProbe(unsigned char* image, ControlView& control) {
    // A second Initialize must not allocate a fresh page: the old probe is still
    // live inside the same image, so just republish its address.
    static void* installed_page = nullptr;
    if (installed_page) {
        control.SetExitProbePtr(reinterpret_cast<LONG64>(installed_page));
        return ERROR_SUCCESS;
    }
    auto* site = image + kNewExitSite;
    if (std::memcmp(site, kNewExitBytes.data(), kNewExitBytes.size()) != 0) {
        return LogInit("exit probe signature mismatch", ERROR_INVALID_DATA);
    }
    DWORD error = ERROR_SUCCESS;
    void* page = AllocateRelay(site + kNewExitBytes.size(), error);
    if (!page) {
        return LogInit("AllocateRelay exit probe", error);
    }
    auto* base = static_cast<unsigned char*>(page);
    constexpr std::size_t kCodeOffset = 16;
    std::vector<unsigned char> code;
    code.reserve(48);
    // lock inc dword ptr [rip-23]: the counter occupies page+0, the instruction
    // sits at page+16 and is seven bytes long, so its next address is page+23.
    code.insert(code.end(), {0xf0, 0xff, 0x05});
    const std::int32_t counter_disp = -23;
    const auto* disp_bytes = reinterpret_cast<const unsigned char*>(&counter_disp);
    code.insert(code.end(), disp_bytes, disp_bytes + 4);
    code.insert(code.end(), kNewExitBytes.begin(), kNewExitBytes.end());
    code.insert(code.end(), {0xff, 0x25, 0, 0, 0, 0});
    const auto return_address = reinterpret_cast<std::uintptr_t>(site + kNewExitBytes.size());
    const auto* ret_bytes = reinterpret_cast<const unsigned char*>(&return_address);
    code.insert(code.end(), ret_bytes, ret_bytes + sizeof(return_address));

    std::memcpy(base + kCodeOffset, code.data(), code.size());

    SYSTEM_INFO system;
    GetSystemInfo(&system);
    DWORD protection;
    if (!VirtualProtect(base, system.dwPageSize, PAGE_EXECUTE_READWRITE, &protection)) {
        error = LogInit("VirtualProtect exit probe", GetLastError());
        VirtualFree(base, 0, MEM_RELEASE);
        return error;
    }
    FlushInstructionCache(GetCurrentProcess(), base, system.dwPageSize);

    DWORD old_protection;
    if (!VirtualProtect(site, kNewExitBytes.size(), PAGE_EXECUTE_READWRITE, &old_protection)) {
        error = LogInit("VirtualProtect exit site", GetLastError());
        VirtualFree(base, 0, MEM_RELEASE);
        return error;
    }
    std::array<unsigned char, kNewExitBytes.size()> patch{};
    patch[0] = 0xe9;
    const auto displacement = static_cast<std::int32_t>(
        reinterpret_cast<std::intptr_t>(base + kCodeOffset) -
        reinterpret_cast<std::intptr_t>(site) - 5);
    std::memcpy(patch.data() + 1, &displacement, sizeof(displacement));
    std::memcpy(site, patch.data(), patch.size());
    if (!VirtualProtect(site, kNewExitBytes.size(), old_protection, &old_protection)) {
        LogInit("VirtualProtect restore exit site", GetLastError());
    }
    FlushInstructionCache(GetCurrentProcess(), site, kNewExitBytes.size());
    installed_page = base;
    control.SetExitProbePtr(reinterpret_cast<LONG64>(base));
    return ERROR_SUCCESS;
}

DWORD InstallCall(HMODULE hook_module, unsigned char* image) {
    if (new_layout) {
        const DWORD hook_error = InstallNewCall(hook_module, image);
        if (hook_error == ERROR_SUCCESS) {
            ControlView control;
            const DWORD probe_error = InstallExitProbe(image, control);
            if (probe_error != ERROR_SUCCESS) {
                LogInit("exit probe not installed", probe_error);
            }
        }
        return hook_error;
    }
    auto* block = image + layout.page_block;
    if (std::memcmp(block, kPageBlockPrefix.data(), kPageBlockPrefix.size()) != 0) {
        return LogInit("candidate call signature mismatch", ERROR_INVALID_DATA);
    }

    const auto* return_address = block + kCountCallOffset + 5;
    DWORD error;
    void* page = AllocateRelay(return_address, error);
    if (!page) {
        return LogInit("VirtualAlloc relay", error);
    }
    // RCX already contains the full result. Add the engine as the second arg.
    unsigned char relay[]{
        0x48, 0x8b, 0xd7,                   // mov rdx, rdi
        0xff, 0x25, 0, 0, 0, 0,             // jmp qword ptr [rip]
        0, 0, 0, 0, 0, 0, 0, 0,
    };
    const auto destination = reinterpret_cast<std::uintptr_t>(&CountAndPrepend);
    std::memcpy(relay + sizeof(relay) - sizeof(destination), &destination, sizeof(destination));
    std::memcpy(page, relay, sizeof(relay));
    DWORD unused;
    if (!VirtualProtect(page, sizeof(relay), PAGE_EXECUTE_READ, &unused)) {
        error = LogInit("VirtualProtect relay", GetLastError());
        VirtualFree(page, 0, MEM_RELEASE);
        return error;
    }
    if (!FlushInstructionCache(GetCurrentProcess(), page, sizeof(relay))) {
        error = LogInit("FlushInstructionCache relay", GetLastError());
        VirtualFree(page, 0, MEM_RELEASE);
        return error;
    }

    auto replacement = kPageBlockBytes;
    std::memcpy(replacement.data(), block, kPageBlockPrefix.size());
    const auto distance = reinterpret_cast<std::intptr_t>(page) -
                          reinterpret_cast<std::intptr_t>(return_address);
    const auto displacement = static_cast<std::int32_t>(distance);
    std::memcpy(replacement.data() + kCountCallOffset + 1,
                &displacement, sizeof(displacement));

    DWORD protection;
    if (!VirtualProtect(block, replacement.size(), PAGE_EXECUTE_READWRITE, &protection)) {
        error = LogInit("VirtualProtect candidate call", GetLastError());
        VirtualFree(page, 0, MEM_RELEASE);
        return error;
    }
    // The service can still call the relay after the external loader stops.
    // The session control disables insertion immediately on the next conversion.
    HMODULE pinned;
    error = ERROR_SUCCESS;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                            reinterpret_cast<LPCWSTR>(hook_module), &pinned)) {
        error = LogInit("GetModuleHandleExW pin", GetLastError());
    } else if (!ExchangeCallBlock(block, replacement)) {
        error = LogInit("candidate call changed during install", ERROR_INVALID_DATA);
    }
    if (!VirtualProtect(block, replacement.size(), protection, &unused)) {
        LogInit("VirtualProtect restore candidate call", GetLastError());
    }
    if (error != ERROR_SUCCESS) {
        VirtualFree(page, 0, MEM_RELEASE);
        return error;
    }
    if (!FlushInstructionCache(GetCurrentProcess(), block, replacement.size())) {
        LogInit("FlushInstructionCache candidate call", GetLastError());
    }
    return LogInit("candidate hook installed", ERROR_SUCCESS);
}

DWORD InitializeServiceHook(HMODULE hook_module) {
    wchar_t path[MAX_PATH];
    const DWORD length = GetModuleFileNameW(hook_module, path, MAX_PATH);
    if (length == 0) {
        return GetLastError();
    }
    if (length >= MAX_PATH) {
        return ERROR_INSUFFICIENT_BUFFER;
    }
    const auto* slash = std::wcsrchr(path, L'\\');
    if (!slash) {
        return ERROR_BAD_PATHNAME;
    }
    const std::wstring module_directory(path, static_cast<std::size_t>(slash + 1 - path));
    debug_path = module_directory + L"debug.flag";
    log_path = module_directory + L"doubao-table-hook.log";
    diag_path = module_directory + L"doubao-table-diag.log";
    diag_flag_path = module_directory + L"diag.flag";
    diag_enabled = GetFileAttributesW(diag_flag_path.c_str()) !=
                   INVALID_FILE_ATTRIBUTES;
    if (!diag_enabled) {
        // Nothing may be written without diag.flag, not even the one-line
        // install record, so the released folder stays clean.
        log_path.clear();
        debug_path.clear();
    }
    table_path = module_directory + L"code_table.txt";
    unified_path = module_directory + L"unified.bin";
    aux_path = module_directory + L"aux1.tsv";
    EnsureAuxLoaded();

    auto* image = reinterpret_cast<unsigned char*>(GetModuleHandleW(nullptr));
    if (!IsSupportedImage(image)) {
        return LogInit("unsupported ImeService image", ERROR_NOT_SUPPORTED);
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(image);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(image + dos->e_lfanew);
    new_layout = nt->FileHeader.TimeDateStamp == kNewImageTimestamp &&
                 nt->OptionalHeader.SizeOfImage == kNewImageSize;
    if (new_layout) {
        layout.input_state = kNewInputState;
        layout.assign_wide = kNewAssignWide;
        layout.build_syllables = kNewBuildSyllables;
        layout.make_phrase = kNewMakePhrase;
        layout.insert_candidate = kNewInsertCandidate;
        layout.candidate_count = kNewCandidateCount;
        layout.ranked_result = 0x3a0;
        layout.page_size = 0;
    }
    if (!ResolveLayout(image)) {
        return LogInit("candidate pattern not found", ERROR_NOT_SUPPORTED);
    }
    native = {reinterpret_cast<decltype(native.input_state)>(image + layout.input_state),
              reinterpret_cast<decltype(native.assign_wide)>(image + layout.assign_wide),
              reinterpret_cast<decltype(native.build_syllables)>(image + layout.build_syllables),
              reinterpret_cast<decltype(native.make_phrase)>(image + layout.make_phrase),
              reinterpret_cast<decltype(native.insert_candidate)>(image + layout.insert_candidate),
              reinterpret_cast<decltype(native.candidate_count)>(image + layout.candidate_count)};
    return InstallCall(hook_module, image);
}

}  // namespace

bool IsImeServiceProcess() {
    static const bool is_service = [] {
        wchar_t path[MAX_PATH];
        const DWORD length = GetModuleFileNameW(nullptr, path, MAX_PATH);
        if (length == 0 || length >= MAX_PATH) {
            return false;
        }
        const auto* slash = std::wcsrchr(path, L'\\');
        return _wcsicmp(slash ? slash + 1 : path, L"ImeService.exe") == 0;
    }();
    return is_service;
}

DWORD EnsureServiceHook(HMODULE hook_module) {
    auto publish = [](DWORD value) {
        ControlView view;
        if (view) {
            view.SetServiceHookResult(static_cast<LONG>(value));
        }
        return value;
    };
    if (!IsImeServiceProcess()) {
        return publish(ERROR_NOT_SUPPORTED);
    }
    // Only a successful install is cached. A failed attempt is kept retryable,
    // because a loader that injected while ImeService was still warming up
    // would otherwise leave this process permanently without a hook: the DLL
    // stays loaded, every later injection call returns the cached error, and
    // the candidate block silently never returns.
    DWORD result = install_result.load(std::memory_order_acquire);
    if (result == ERROR_SUCCESS) {
        return publish(result);
    }
    std::lock_guard<std::mutex> lock(install_mutex);
    result = install_result.load(std::memory_order_relaxed);
    if (result == ERROR_SUCCESS) {
        return publish(result);
    }
    result = InitializeServiceHook(hook_module);
    install_result.store(result == ERROR_SUCCESS ? ERROR_SUCCESS : ERROR_IO_PENDING,
                         std::memory_order_release);
    return publish(result);
}

}  // namespace doubao_table

#endif
