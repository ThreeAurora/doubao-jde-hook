#include "control.h"
#include "service_hook.h"
#include "alias.h"
#include "code_table.h"
#include "shuangpin_decode.h"
#include <windows.h>
#include <imm.h>
#include <msctf.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>

namespace {

// The x86 RPC exports use cdecl. Only the Windows message hook uses CALLBACK.
using KeyDownFn = int(__cdecl*)(const char*, int, unsigned long long, const char*);
using KeyUpFn = int(__cdecl*)(const char*, int);
using GetCompFn = int(__cdecl*)(const char*, char*, int, int*);
using GetCandidatesFn = int(__cdecl*)(const char*, char*, int, int*, int*, int*);
using KeyEventFn = int(__cdecl*)(const char*, int, unsigned long long, const char*,
                                int, int, int, int, unsigned char,
                                char*, int, int*, char*, int, int*, int*);

HMODULE self_module = nullptr;
HMODULE hooked_core = nullptr;
KeyDownFn original_key_down = nullptr;
KeyUpFn original_key_up = nullptr;
GetCompFn original_get_comp = nullptr;
GetCandidatesFn original_get_candidates = nullptr;
KeyEventFn original_key_event = nullptr;
std::mutex install_mutex;
std::atomic<bool> client_installed{false};
thread_local bool f8_pressed = false;
thread_local int selection_key_up = 0;

// The user types 小鹤 keys; doubao stays in full-pinyin mode. We keep the raw
// keystrokes, publish them for the service hook (which matches simple-he), and
// rewrite doubao's composition to the full-pinyin expansion.
std::mutex raw_mutex;
std::string raw_keys;
// Letters actually sent to doubao (separators excluded), so backspacing the
// composition uses the same count doubao received.
std::string sent_letters;
std::mutex shadow_mutex;
std::string shadow_candidates;
std::size_t shadow_count = 0;
std::string shadow_source;
std::once_flag client_table_once;
doubao_table::CodeTable client_table;
bool client_table_loaded = false;

const std::vector<std::string>& ClientSimpleMatches(const std::string& code) {
    static const std::vector<std::string> empty;
    if (code.empty() || code.size() > 3) {
        return empty;
    }
    std::call_once(client_table_once, [&]() {
        wchar_t path[MAX_PATH];
        const DWORD length = GetModuleFileNameW(self_module, path, MAX_PATH);
        if (length == 0 || length >= MAX_PATH) {
            return;
        }
        std::wstring directory(path, length);
        directory = directory.substr(0, directory.find_last_of(L"\\/"));
        client_table_loaded = client_table.Load(directory + L"\\code_table.txt");
    });
    if (!client_table_loaded) {
        return empty;
    }
    static thread_local std::vector<std::string> matches;
    matches = client_table.Matches(code, 3);
    return matches;
}

bool CanCommitSelection(int key) {
    if (key != VK_OEM_1 && key != VK_OEM_7) {
        return false;
    }
    doubao_table::ControlView control;
    if (!control.insert_enabled()) {
        return false;
    }
    const std::string raw = control.raw_keys();
    const auto& matches = ClientSimpleMatches(raw);
    const std::size_t index = key == VK_OEM_1 ? 1 : 2;
    return matches.size() > index;
}

void PublishRaw(const std::string& keys) {
    doubao_table::ControlPublisher publisher;
    if (publisher) {
        publisher.SetRawKeys(keys);
    }
}

// Doubao is a TSF input processor. The legacy IMM composition string stays
// empty inside it, so ImmGetCompositionStringW always reports "not composing".
// The TSF composition view is the authoritative signal: while doubao holds a
// composition, ITfContext::EnumCompositions returns at least one view.
bool TsfCompositionActive() {
    bool active = false;
    const HRESULT init = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    const bool uninit = SUCCEEDED(init);
    if (SUCCEEDED(init) || init == RPC_E_CHANGED_MODE) {
        ITfThreadMgr* thread_manager = nullptr;
        if (SUCCEEDED(CoCreateInstance(CLSID_TF_ThreadMgr, nullptr, CLSCTX_INPROC_SERVER,
                                       IID_ITfThreadMgr,
                                       reinterpret_cast<void**>(&thread_manager))) &&
            thread_manager) {
            ITfDocumentMgr* document_manager = nullptr;
            if (SUCCEEDED(thread_manager->GetFocus(&document_manager)) &&
                document_manager) {
                ITfContext* context = nullptr;
                if (SUCCEEDED(document_manager->GetTop(&context)) && context) {
                    ITfContextOwnerCompositionServices* services = nullptr;
                    if (SUCCEEDED(context->QueryInterface(
                            IID_ITfContextOwnerCompositionServices,
                            reinterpret_cast<void**>(&services))) &&
                        services) {
                        IEnumITfCompositionView* views = nullptr;
                        if (SUCCEEDED(services->EnumCompositions(&views)) && views) {
                            ITfCompositionView* view = nullptr;
                            active = views->Next(1, &view, nullptr) == S_OK && view != nullptr;
                            if (view) {
                                view->Release();
                            }
                            views->Release();
                        }
                        services->Release();
                    }
                    context->Release();
                }
                document_manager->Release();
            }
            thread_manager->Release();
        }
        if (uninit) {
            CoUninitialize();
        }
    }
    return active;
}

void PublishCompositionState() {
    LONG active = 0;
    if (TsfCompositionActive()) {
        active = 1;
    } else {
        const HWND focus = GetFocus();
        if (focus) {
            const HIMC context = ImmGetContext(focus);
            if (context) {
                active = ImmGetCompositionStringW(context, GCS_COMPSTR, nullptr, 0) > 0 ? 1 : 0;
                ImmReleaseContext(focus, context);
            }
        }
    }
    doubao_table::ControlPublisher publisher;
    publisher.SetCompositionActive(active != 0);
}

void RawReset() {
    {
        std::lock_guard<std::mutex> lock(raw_mutex);
        raw_keys.clear();
        sent_letters.clear();
    }
    doubao_table::ControlView control;
    if (control.track_raw()) {
        PublishRaw(std::string());
    }
}

std::string RawSnapshot() {
    std::lock_guard<std::mutex> lock(raw_mutex);
    return raw_keys;
}

std::size_t SentLettersCount() {
    std::lock_guard<std::mutex> lock(raw_mutex);
    return sent_letters.size();
}

void RawPush(char letter) {
    std::string snapshot;
    {
        std::lock_guard<std::mutex> lock(raw_mutex);
        if (raw_keys.size() < 48) {
            raw_keys.push_back(letter);
        }
        snapshot = raw_keys;
    }
    PublishRaw(snapshot);
}

void RawPop() {
    std::string snapshot;
    {
        std::lock_guard<std::mutex> lock(raw_mutex);
        if (!raw_keys.empty()) {
            raw_keys.pop_back();
        }
        snapshot = raw_keys;
    }
    PublishRaw(snapshot);
}

bool IsLetterKey(int key) {
    return key >= 'A' && key <= 'Z';
}

int MappedAliasKey(const doubao_table::ControlView& control, int key) {
    if (!control.alias_enabled() || !IsLetterKey(key) ||
        (GetAsyncKeyState(VK_SHIFT) & 0x8000) != 0 ||
        (GetKeyState(VK_CAPITAL) & 1) != 0) {
        return key;
    }
    const std::string raw = control.raw_keys();
    if (raw.size() < 2 || raw.size() > 8 || (raw.size() % 2) != 0) {
        return key;
    }
    const char mapped = doubao_table::AliasSecond(raw[raw.size() - 2], raw.back());
    if (mapped == raw.back()) {
        return key;
    }
    return mapped - 'a' + 'A';
}

// zh/ch/sh are full-pinyin initials. A three-letter or longer input starting
// with one of them is far more likely full pinyin than a 小鹤 syllable; for
// example "shi" must not become "sang'ch".
bool LooksLikeFullPinyin(const std::string& keys) {
    if (keys.size() < 3) {
        return false;
    }
    return (keys[0] == 'z' && keys[1] == 'h') ||
           (keys[0] == 'c' && keys[1] == 'h') ||
           (keys[0] == 's' && keys[1] == 'h');
}

// The engine composes full pinyin, but the user should see what they typed.
// GetCompTextUtf8 only feeds the UI, so overriding it changes the display
// without touching engine state.
void TraceClient(const char* message, long long value);
void ShadowQuery(const char* pipe, unsigned long long timestamp, const char* process,
                 int argument5, int argument6, int argument7, int argument8,
                 unsigned char argument9, char* commit, int commit_capacity,
                 int* commit_length, char* comp, int comp_capacity,
                 int* comp_length, int* cursor);

int __cdecl HookGetComp(const char* pipe, char* output, int capacity, int* cursor) {
    doubao_table::ControlView control;
    if (control.alias_enabled()) {
        const std::string keys = control.raw_keys();
        if (!keys.empty() && output && capacity > 0) {
            const int length = static_cast<int>(
                keys.size() < static_cast<std::size_t>(capacity - 1)
                    ? keys.size()
                    : static_cast<std::size_t>(capacity - 1));
            std::memcpy(output, keys.data(), static_cast<std::size_t>(length));
            output[length] = '\0';
            if (cursor) {
                *cursor = length;
            }
            return length;
        }
    }
    return original_get_comp(pipe, output, capacity, cursor);
}

int __cdecl HookGetCandidates(const char* pipe, char* output, int capacity,
                              int* selected, int* previous, int* next) {
    return original_get_candidates(pipe, output, capacity, selected, previous, next);
}

enum class ToggleKey { Forward, Toggle, Repeat };

ToggleKey HandleKeyDown(int key) {
    if (key != VK_F8) {
        if (f8_pressed && !(GetAsyncKeyState(VK_F8) & 0x8000)) {
            f8_pressed = false;
        }
        return ToggleKey::Forward;
    }

    doubao_table::ControlView control;
    if (!control) {
        f8_pressed = false;
        return ToggleKey::Forward;
    }
    if (f8_pressed) {
        return ToggleKey::Repeat;
    }
    f8_pressed = true;
    control.Toggle();
    return ToggleKey::Toggle;
}

void TraceSelection(int key, int composition_length) {
    wchar_t path[MAX_PATH];
    const DWORD length = GetModuleFileNameW(self_module, path, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) {
        return;
    }
    std::wstring directory(path, length);
    directory = directory.substr(0, directory.find_last_of(L"\\/"));
    if (GetFileAttributesW((directory + L"\\debug.flag").c_str()) == INVALID_FILE_ATTRIBUTES) {
        return;
    }
    HANDLE file = CreateFileW((directory + L"\\doubao-table-client.log").c_str(), FILE_APPEND_DATA,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return;
    }
    char line[160];
    const int written = std::snprintf(line, sizeof(line),
        "[%lu] selection key=0x%X composition=%d\r\n", GetCurrentProcessId(), key, composition_length);
    if (written > 0 && written < static_cast<int>(sizeof(line))) {
        DWORD bytes;
        WriteFile(file, line, static_cast<DWORD>(written), &bytes, nullptr);
    }
    CloseHandle(file);
}

void TraceClient(const char* message, long long value) {
    wchar_t path[MAX_PATH];
    const DWORD length = GetModuleFileNameW(self_module, path, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) {
        return;
    }
    std::wstring directory(path, length);
    directory = directory.substr(0, directory.find_last_of(L"\\/"));
    if (GetFileAttributesW((directory + L"\\debug.flag").c_str()) == INVALID_FILE_ATTRIBUTES) {
        return;
    }
    HANDLE file = CreateFileW(L"C:\\Users\\Administrator\\AppData\\Local\\Temp\\doubao-client.log",
                              FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return;
    }
    char line[160];
    const int written = std::snprintf(line, sizeof(line), "[%lu] %s value=%lld\r\n",
                                      GetCurrentProcessId(), message, value);
    if (written > 0 && written < static_cast<int>(sizeof(line))) {
        DWORD bytes;
        WriteFile(file, line, static_cast<DWORD>(written), &bytes, nullptr);
    }
    CloseHandle(file);
}

int TranslateSelectionKey(const char* pipe, int key) {
    if ((key != VK_OEM_1 && key != VK_OEM_7) || !original_get_comp) {
        return key;
    }
    if (CanCommitSelection(key)) {
        return key;
    }
    doubao_table::ControlView control;
    if (!control.insert_enabled()) {
        return key;
    }
    char composition[4096];
    int cursor = 0;
    const int length = original_get_comp(pipe, composition, sizeof(composition), &cursor);
    TraceSelection(key, length);
    if (length <= 0) {
        return key;
    }
    return key == VK_OEM_1 ? '2' : '3';
}

// What doubao should be composing for the current raw 小鹤 keystrokes.
// Empty means "leave doubao alone".
std::string TargetExpansion(const std::string& keys) {
    if (keys.empty()) {
        return {};
    }
    const doubao_table::Decoded decoded = doubao_table::DecodeShuangpin(keys);
    // Odd-length input is almost always a per-character abbreviation
    // ("vyuma" = 这有什么啊), while even-length input is double pinyin
    // ("vrhx" = 转化). Prefer the matching reading first.
    const bool abbreviation = (keys.size() % 2) != 0;
    if (abbreviation) {
        if (decoded.initials_ok && !decoded.initials.empty()) {
            return decoded.initials;
        }
        if (decoded.full_ok && !decoded.full.empty()) {
            return decoded.full;
        }
    } else {
        if (decoded.full_ok && !decoded.full.empty()) {
            return decoded.full;
        }
        if (decoded.initials_ok && !decoded.initials.empty()) {
            return decoded.initials;
        }
    }
    return {};
}

// Full-pinyin spelling for the shadow query:
//   even length -> complete double pinyin ("veyzuama" -> zheyou'sha'ma)
//   odd length  -> per-character initials ("nvuzmla" -> n'zh'sh'z'm'l'a)
std::string TranslateToFullPinyin(const std::string& keys) {
    if (keys.empty()) {
        return {};
    }
    const doubao_table::Decoded decoded = doubao_table::DecodeShuangpin(keys);
    const std::string& spelled = (keys.size() % 2 == 1) ? decoded.initials : decoded.full;
    std::string out;
    for (const char c : spelled) {
        if (c != '\'') {
            out.push_back(c);
        }
    }
    return out;
}

std::string ExpandWithSeparators(const std::string& expanded) {
    // DecodeShuangpin already joins syllables with '\''; keep it as is.
    return expanded;
}

// Rewrite doubao's composition so it equals `target`, using only KeyEvent
// calls. Returns the last RPC result.
int RewriteComposition(const char* pipe, int key, unsigned long long timestamp,
                       const char* process, int argument5, int argument6,
                       int argument7, int argument8, unsigned char argument9,
                       char* commit, int commit_capacity, int* commit_length,
                       char* comp, int comp_capacity, int* comp_length, int* cursor) {
    std::string previous;
    {
        std::lock_guard<std::mutex> lock(raw_mutex);
        previous = sent_letters;
    }
    const std::string target = ExpandWithSeparators(TargetExpansion(RawSnapshot()));
    // Letters doubao will actually hold; separators are only visual grouping.
    std::string target_letters;
    for (const char c : target) {
        if (c != '\'') {
            target_letters.push_back(c);
        }
    }

    // Undecodable keystrokes: leave doubao untouched and let it handle the key.
    if (target_letters.empty()) {
        return original_key_event(pipe, key, timestamp, process, argument5, argument6,
                                  argument7, argument8, argument9, commit, commit_capacity,
                                  commit_length, comp, comp_capacity, comp_length, cursor);
    }

    int result = 0;
    // Only ever append. A 小鹤 prefix maps to a longer full-pinyin prefix, so
    // the engine never has to be cleared, and the candidate window never blinks.
    std::size_t common = 0;
    // Backspace must rebuild from scratch. Keeping a common prefix here made
    // the engine and sent_letters drift apart and produced phantom letters.
    if (key != VK_BACK) {
        while (common < previous.size() && common < target_letters.size() &&
               previous[common] == target_letters[common]) {
            ++common;
        }
    }
    if (common != previous.size()) {
        // The expansion rewrote already-typed letters (rare, e.g. u -> sh
        // followed by a pair that is not a syllable). Rebuild from scratch.
        for (std::size_t i = 0; i < previous.size(); ++i) {
            result = original_key_event(pipe, VK_BACK, timestamp, process, argument5,
                                        argument6, argument7, argument8, argument9,
                                        commit, commit_capacity, commit_length, comp,
                                        comp_capacity, comp_length, cursor);
        }
        common = 0;
    }
    for (std::size_t i = common; i < target_letters.size(); ++i) {
        const int vk = static_cast<int>(target_letters[i] - 'a' + 'A');
        result = original_key_event(pipe, vk, timestamp, process, argument5, argument6,
                                    argument7, argument8, argument9, commit, commit_capacity,
                                    commit_length, comp, comp_capacity, comp_length, cursor);
    }

    {
        std::lock_guard<std::mutex> lock(raw_mutex);
        sent_letters = target_letters;
    }
    return result;
}

// The current input is full pinyin. Remove whatever translated letters are in
// the engine and replay the raw keystrokes so doubao sees exactly the user's
// spelling.
int ReplayRawKeys(const char* pipe, unsigned long long timestamp, const char* process,
                  int argument5, int argument6, int argument7, int argument8,
                  unsigned char argument9, char* commit, int commit_capacity,
                  int* commit_length, char* comp, int comp_capacity,
                  int* comp_length, int* cursor) {
    std::string keys;
    std::size_t previous = 0;
    {
        std::lock_guard<std::mutex> lock(raw_mutex);
        keys = raw_keys;
        previous = sent_letters.size();
    }
    int result = 0;
    for (std::size_t i = 0; i < previous; ++i) {
        result = original_key_event(pipe, VK_BACK, timestamp, process, argument5, argument6,
                                    argument7, argument8, argument9, commit, commit_capacity,
                                    commit_length, comp, comp_capacity, comp_length, cursor);
    }
    for (const char c : keys) {
        const int vk = static_cast<int>(c - 'a' + 'A');
        result = original_key_event(pipe, vk, timestamp, process, argument5, argument6,
                                    argument7, argument8, argument9, commit, commit_capacity,
                                    commit_length, comp, comp_capacity, comp_length, cursor);
    }
    {
        std::lock_guard<std::mutex> lock(raw_mutex);
        sent_letters = keys;
    }
    return result;
}

// Ask doubao's full-pinyin engine for candidates without leaving the raw
// composition in place. The current composition is saved, replaced by the
// full-pinyin spelling, and restored afterwards.
void ShadowQuery(const char* pipe, unsigned long long timestamp, const char* process,
                 int argument5, int argument6, int argument7, int argument8,
                 unsigned char argument9, char* commit, int commit_capacity,
                 int* commit_length, char* comp, int comp_capacity,
                 int* comp_length, int* cursor) {
    const std::string keys = RawSnapshot();
    TraceClient("shadow", static_cast<long long>(keys.size()));
    if (keys.size() < 2 || !original_get_comp || !original_get_candidates) {
        return;
    }
    const std::string pinyin = TranslateToFullPinyin(keys);
    if (pinyin.empty()) {
        return;
    }

    char saved[4096];
    int saved_len = 0;
    original_get_comp(pipe, saved, sizeof(saved), &saved_len);

    // Let the service hook look up the full-pinyin code instead of the raw
    // double-pinyin keys during the shadow pass.
    PublishRaw(std::string());

    // Private output buffers: the shadow pass must never write through the
    // foreground commit/comp pointers, or the UI flickers.
    char shadow_commit[0x400];
    char shadow_comp[0x400];
    int shadow_commit_len = 0;
    int shadow_comp_len = 0;
    int shadow_cursor = 0;
    auto shadow_key = [&](int vk) {
        // Try the sixth slot as the keyboard type: 256 = full pinyin, so the
        // shadow pass reaches doubao's cloud candidates.
        return original_key_event(pipe, vk, timestamp, process, argument5, 256,
                                  argument7, argument8, argument9,
                                  shadow_commit, sizeof(shadow_commit), &shadow_commit_len,
                                  shadow_comp, sizeof(shadow_comp), &shadow_comp_len,
                                  &shadow_cursor);
    };

    for (int i = 0; i < saved_len; ++i) {
        shadow_key(VK_BACK);
    }
    for (const char c : pinyin) {
        shadow_key(static_cast<int>(c - 'a' + 'A'));
    }
    char cands[0x8000];
    int selected = 0;
    int previous = 0;
    int next = 0;
    const int count =
        original_get_candidates(pipe, cands, sizeof(cands), &selected, &previous, &next);
    {
        std::lock_guard<std::mutex> lock(shadow_mutex);
        shadow_candidates.assign(cands, std::strlen(cands));
        shadow_count = count > 0 ? static_cast<std::size_t>(count) : 0;
    }
    for (std::size_t i = 0; i < pinyin.size(); ++i) {
        shadow_key(VK_BACK);
    }
    for (const char c : keys) {
        shadow_key(static_cast<int>(c - 'a' + 'A'));
    }
    PublishRaw(keys);
}

int __cdecl HookKeyDown(const char* pipe, int key, unsigned long long timestamp, const char* process) {
    TraceClient("keydown", key);
    switch (HandleKeyDown(key)) {
        case ToggleKey::Forward: {
            doubao_table::ControlView control;
            if (CanCommitSelection(key)) {
                selection_key_up = key;
                return 1;
            }
            const int mapped_key = MappedAliasKey(control, key);
            if (control.track_raw() && IsLetterKey(key)) {
                RawPush(static_cast<char>('a' + key - 'A'));
            }
            // Shift commits the composition in doubao. Clear the raw buffer
            // so the next letter is not appended to the committed code.
            if (control.track_raw() &&
                (key == VK_SHIFT || key == VK_LSHIFT || key == VK_RSHIFT)) {
                RawReset();
            }
            const int translated = TranslateSelectionKey(pipe, key);
            if (translated != key) {
                selection_key_up = key;
            }
            return original_key_down(pipe, mapped_key, timestamp, process);
        }
        case ToggleKey::Repeat:
            return 1;
        case ToggleKey::Toggle: {
            const int result = original_key_down(pipe, VK_ESCAPE, timestamp, process);
            original_key_up(pipe, VK_ESCAPE);
            return result > 0 ? result : 1;
        }
    }
    return 1;
}

int __cdecl HookKeyUp(const char* pipe, int key) {
    if (key == VK_F8 && f8_pressed) {
        f8_pressed = false;
        return 1;
    }
    if (key == selection_key_up) {
        selection_key_up = 0;
        return original_key_up(pipe, key == VK_OEM_1 ? '2' : '3');
    }
    doubao_table::ControlView control;
    return original_key_up(pipe, MappedAliasKey(control, key));
}

void ClearText(char* output, int capacity, int* length) {
    if (output && capacity > 0) {
        output[0] = '\0';
    }
    if (length) {
        *length = 0;
    }
}

int __cdecl HookKeyEvent(const char* pipe, int key, unsigned long long timestamp, const char* process,
                        int argument5, int argument6, int argument7, int argument8,
                        unsigned char argument9, char* commit, int commit_capacity,
                        int* commit_length, char* comp, int comp_capacity,
                        int* comp_length, int* cursor) {
    const ToggleKey action = HandleKeyDown(key);
    if (action == ToggleKey::Repeat) {
        ClearText(commit, commit_capacity, commit_length);
        ClearText(comp, comp_capacity, comp_length);
        if (cursor) {
            *cursor = 0;
        }
        return 1;
    }
    if (action == ToggleKey::Toggle) {
        RawReset();
        const int result = original_key_event(pipe, VK_ESCAPE, timestamp, process,
                                              argument5, argument6, argument7, argument8,
                                              argument9, commit, commit_capacity, commit_length,
                                              comp, comp_capacity, comp_length, cursor);
        if (result > 0) {
            return result;
        }
        ClearText(commit, commit_capacity, commit_length);
        ClearText(comp, comp_capacity, comp_length);
        if (cursor) {
            *cursor = 0;
        }
        return 1;
    }

    if (CanCommitSelection(key)) {
        doubao_table::ControlView control;
        const std::string raw = control.raw_keys();
        const auto& matches = ClientSimpleMatches(raw);
        const std::size_t index = key == VK_OEM_1 ? 1 : 2;
        if (matches.size() > index) {
            char private_commit[0x400]{};
            char private_comp[0x400]{};
            int private_commit_len = 0;
            int private_comp_len = 0;
            int private_cursor = 0;
            original_key_event(pipe, VK_ESCAPE, timestamp, process, argument5,
                               argument6, argument7, argument8, argument9,
                               private_commit, sizeof(private_commit), &private_commit_len,
                               private_comp, sizeof(private_comp), &private_comp_len,
                               &private_cursor);
            ClearText(comp, comp_capacity, comp_length);
            if (cursor) {
                *cursor = 0;
            }
            const std::string& text = matches[index];
            if (commit && commit_capacity > 0) {
                const int length = static_cast<int>(
                    std::min<std::size_t>(text.size(), static_cast<std::size_t>(commit_capacity - 1)));
                std::memcpy(commit, text.data(), static_cast<std::size_t>(length));
                commit[length] = '\0';
                if (commit_length) {
                    *commit_length = length;
                }
            }
            selection_key_up = key;
            return 1;
        }
    }

    doubao_table::ControlView control;
    const bool tracking = control.track_raw();
    const int mapped_key = MappedAliasKey(control, key);

    if (tracking && IsLetterKey(key)) {
        TraceClient("letter", key);
        RawPush(static_cast<char>('a' + key - 'A'));
        return original_key_event(pipe, key, timestamp, process, argument5,
                                  argument6, argument7, argument8, argument9,
                                  commit, commit_capacity, commit_length,
                                  comp, comp_capacity, comp_length, cursor);
    }

    if (tracking && key == VK_BACK) {
        RawPop();
        return original_key_event(pipe, key, timestamp, process, argument5, argument6,
                                  argument7, argument8, argument9, commit, commit_capacity,
                                  commit_length, comp, comp_capacity, comp_length, cursor);
    }

    const int translated = TranslateSelectionKey(pipe, key);
    if (translated != key) {
        selection_key_up = key;
    }

    // The service hook needs the raw keystrokes while it builds candidates for
    // this commit, so only clear them after doubao has handled the key.
    const int result = original_key_event(pipe, mapped_key, timestamp, process, argument5,
                                          argument6, argument7, argument8, argument9,
                                          commit, commit_capacity, commit_length, comp,
                                          comp_capacity, comp_length, cursor);
    // Digits and the ;/' aliases commit a candidate too. Without clearing the
    // raw buffer here, the next letter is appended to the previous code and
    // "hu" + "2" + "m" becomes "hum".
    const bool selection_commit = (key >= '1' && key <= '9') || translated != key ||
                                  key == VK_SHIFT || key == VK_LSHIFT || key == VK_RSHIFT;
    if (key == VK_ESCAPE || key == VK_SPACE || key == VK_RETURN || selection_commit) {
        RawReset();
    }
    return result;
}

struct ImportHook {
    const char* name;
    void* replacement;
    void* original = nullptr;
    void** slot = nullptr;
};

ImportHook client_hooks[] = {
    {"RpcPipe_KeyDown", reinterpret_cast<void*>(&HookKeyDown)},
    {"RpcPipe_KeyUp", reinterpret_cast<void*>(&HookKeyUp)},
    {"RpcPipe_KeyEvent", reinterpret_cast<void*>(&HookKeyEvent)},
    {"RpcPipe_GetCompTextUtf8", reinterpret_cast<void*>(&HookGetComp)},
    {"RpcPipe_GetCandidateListUtf8", reinterpret_cast<void*>(&HookGetCandidates)},
};

bool FindKeyImports(HMODULE core, HMODULE rpc) {
    auto* base = reinterpret_cast<unsigned char*>(core);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    const DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (!rva) {
        return false;
    }
    for (auto* descriptor = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + rva);
         descriptor->Name; ++descriptor) {
        const auto* library = reinterpret_cast<const char*>(base + descriptor->Name);
        if (_stricmp(library, "doubaoime-rpc-new.dll") != 0 || !descriptor->OriginalFirstThunk) {
            continue;
        }
        auto* names = reinterpret_cast<const IMAGE_THUNK_DATA*>(base + descriptor->OriginalFirstThunk);
        auto* slots = reinterpret_cast<IMAGE_THUNK_DATA*>(base + descriptor->FirstThunk);
        for (; names->u1.AddressOfData; ++names, ++slots) {
            if (IMAGE_SNAP_BY_ORDINAL(names->u1.Ordinal)) {
                continue;
            }
            const auto* entry = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(
                base + names->u1.AddressOfData);
            for (auto& hook : client_hooks) {
                if (std::strcmp(entry->Name, hook.name) == 0) {
                    hook.slot = reinterpret_cast<void**>(&slots->u1.Function);
                    hook.original = reinterpret_cast<void*>(GetProcAddress(rpc, hook.name));
                }
            }
        }
        for (const auto& hook : client_hooks) {
            if (!hook.slot || !hook.original) {
                return false;
            }
        }
        return true;
    }
    return false;
}

bool ReplaceImport(const ImportHook& hook, void* expected, void* replacement) {
    DWORD protection;
    if (!VirtualProtect(hook.slot, sizeof(void*), PAGE_READWRITE, &protection)) {
        return false;
    }
    void* current = InterlockedCompareExchangePointer(hook.slot, replacement, expected);
    if (current != expected) {
        // Older builds may have hooked this slot first. Let the newest build
        // take it over instead of silently failing and leaving only the old
        // (or no) hook installed.
        InterlockedExchangePointer(hook.slot, replacement);
    }
    DWORD unused;
    VirtualProtect(hook.slot, sizeof(void*), protection, &unused);
    return true;
}

void EnsureClientHook() {
    TraceClient("ensure", client_installed.load(std::memory_order_relaxed) ? 1 : 0);
    if (client_installed.load(std::memory_order_acquire)) {
        return;
    }
    HMODULE core = GetModuleHandleW(L"tsf-oime-core.dll");
    HMODULE rpc = GetModuleHandleW(L"doubaoime-rpc-new.dll");
    if (!core || !rpc) {
        TraceClient("missing-modules", 0);
        return;
    }
    std::lock_guard<std::mutex> lock(install_mutex);
    if (client_installed.load(std::memory_order_relaxed) || !FindKeyImports(core, rpc)) {
        TraceClient("find-imports-failed", 0);
        return;
    }
    original_key_down = reinterpret_cast<KeyDownFn>(client_hooks[0].original);
    original_key_up = reinterpret_cast<KeyUpFn>(client_hooks[1].original);
    original_key_event = reinterpret_cast<KeyEventFn>(client_hooks[2].original);
    original_get_comp = reinterpret_cast<GetCompFn>(client_hooks[3].original);
    original_get_candidates =
        reinterpret_cast<GetCandidatesFn>(client_hooks[4].original);
    if (!original_get_comp || !original_get_candidates) {
        return;
    }

    std::size_t patched = 0;
    for (const auto& hook : client_hooks) {
        if (!ReplaceImport(hook, hook.original, hook.replacement)) {
            TraceClient("replace-failed", static_cast<long long>(patched));
            while (patched != 0) {
                const auto& previous = client_hooks[--patched];
                ReplaceImport(previous, previous.replacement, previous.original);
            }
            return;
        }
        ++patched;
    }
    TraceClient("client-installed", static_cast<long long>(patched));
    hooked_core = core;
    client_installed.store(true, std::memory_order_release);
}

void UninstallClientHook() {
    if (GetModuleHandleW(L"tsf-oime-core.dll") != hooked_core) {
        return;
    }
    for (const auto& hook : client_hooks) {
        ReplaceImport(hook, hook.replacement, hook.original);
    }
}

}  // namespace

#ifdef _WIN64
// Call only after the DLL has finished loading in the current process.
extern "C" __declspec(dllexport) DWORD WINAPI DoubaoTableInitialize() {
    return doubao_table::EnsureServiceHook(self_module);
}
#endif

extern "C" __declspec(dllexport) LRESULT CALLBACK DoubaoTableHookProc(int code, WPARAM wparam,
                                                                       LPARAM lparam) {
    if (code >= 0) {
#ifdef _WIN64
        if (doubao_table::IsImeServiceProcess()) {
            doubao_table::EnsureServiceHook(self_module);
        } else
#endif
        {
            // Refresh only on input/focus traffic. WH_GETMESSAGE fires for
            // every message the host pumps, and a TSF enumeration per message
            // would burn the UI thread for nothing.
            if (wparam == WM_KEYDOWN || wparam == WM_KEYUP || wparam == WM_CHAR ||
                wparam == WM_SETFOCUS || wparam == WM_KILLFOCUS ||
                wparam == WM_IME_STARTCOMPOSITION || wparam == WM_IME_ENDCOMPOSITION ||
                wparam == WM_IME_COMPOSITION) {
                PublishCompositionState();
            }
            EnsureClientHook();
        }
    }
    return CallNextHookEx(nullptr, code, wparam, lparam);
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID reserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        self_module = module;
        DisableThreadLibraryCalls(module);
    } else if (reason == DLL_PROCESS_DETACH && reserved == nullptr &&
               client_installed.load(std::memory_order_acquire)) {
        UninstallClientHook();
    }
    return TRUE;
}
