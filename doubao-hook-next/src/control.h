#pragma once

#include <windows.h>

#include <cstring>
#include <string>

namespace doubao_table {

inline constexpr wchar_t kLoaderMutex[] = L"Local\\DoubaoTableHook.Loader";
inline constexpr wchar_t kControlMapping[] = L"Local\\DoubaoTableHook.Control";

struct ControlState {
    volatile LONG enabled;
    volatile LONG single_char;
    volatile LONG raw_len;
    volatile LONG raw_seq;
    char raw_keys[64];
    // Candidate insertion is independent from client-side composition
    // rewriting. Older clients only know `enabled`; keep it cleared so they
    // leave the engine's composition alone, and let the service insert from
    // the raw composition instead.
    volatile LONG insert_enabled;
    // First candidate chosen by the service hook for the current composition.
    // The client commits this text itself so doubao never commits its
    // full-pinyin spelling or leaves leftover letters behind.
    volatile LONG commit_len;
    char commit_word[64];
    // New clients translate 小鹤 keys into full pinyin. Older clients only
    // know `enabled`, which stays cleared so their buggy rewrite path is off.
    volatile LONG translate_enabled;
    // Track raw keystrokes for the service hook without rewriting doubao's
    // composition or display.
    volatile LONG track_raw;
    // One-shot request: the next composition must use doubao's native list so
    // the client's selected index resets after ;/' selection.
    volatile LONG skip_next;
    // Sequence handshake for four-code native candidate caching. The loader
    // publishes the active sequence; the service marks the matching code
    // ready after caching so a fast fifth key can wait for it.
    volatile LONG active_seq;
    volatile LONG cache_ready_seq;
    char cache_code[64];
    // The service acknowledges the exact raw-code sequence after it has
    // finished inserting the simple-he block. Selection keys wait for this so
    // a fast ;/' cannot select from a stale native-only list.
    volatile LONG candidate_ready_seq;
    char candidate_ready_code[64];
    // Foreground process for correlating service-side candidate decisions
    // with the loader's key log.
    volatile LONG foreground_pid;
    // Phonetic aliases are applied to the key sent to doubao as well as to
    // simple-he lookup. The UI keeps showing the user's original raw code.
    volatile LONG alias_enabled;
    // Published by the client hook from inside the foreground process, where
    // ImmGetContext can see the real legacy/TSF composition state.
    volatile LONG composition_active;
    // Last result of the service-side hook install, so the loader can tell a
    // failed injection from one that was simply never attempted.
    volatile LONG service_hook_result;
    // How many times the service-side detour actually ran. The loader reads it
    // when the insertion side goes quiet: a frozen counter means the call site
    // stopped reaching our relay, a rising one means we ran and chose not to
    // insert, and those two have completely different root causes.
    volatile LONG service_calls;
    // Number of candidate blocks the service really prepended, so a detour that
    // runs without ever landing a block is visible too.
    volatile LONG service_inserts;
    // GetTickCount() stamps of the last detour entry and the last successful
    // insert. Read when the user reports the hook went quiet: a stale call
    // stamp means the engine stopped reaching our relay, a fresh call stamp
    // with a stale insert stamp means we ran and declined.
    volatile LONG last_call_ms;
    volatile LONG last_insert_ms;
    // Probe installed on the render-side candidate exit (0x113c98f). Counts how
    // often that path is taken so the loader can tell whether the exit covers
    // the inputs where the build-side hook goes silent.
    volatile LONG exit_probe_calls;
    volatile LONG exit_probe_pad;
    volatile LONG64 exit_probe_ptr;
};

// The x64 loader owns the mutex for the life of the session. A stopped loader
// also disables an ImeService hook that still has a live native call site.
inline bool LoaderIsRunning() {
    HANDLE owner = OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, kLoaderMutex);
    if (!owner) {
        return false;
    }
    const DWORD wait = WaitForSingleObject(owner, 0);
    if (wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED) {
        ReleaseMutex(owner);
    }
    CloseHandle(owner);
    return wait == WAIT_TIMEOUT;
}

class ControlView {
public:
    ControlView() {
        if (LoaderIsRunning()) {
            HANDLE mapping = OpenFileMappingW(FILE_MAP_WRITE, FALSE, kControlMapping);
            if (mapping) {
                state_ = static_cast<ControlState*>(
                    MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, sizeof(ControlState)));
                CloseHandle(mapping);
            }
        }
    }

    ~ControlView() {
        if (state_) {
            UnmapViewOfFile(state_);
        }
    }

    ControlView(const ControlView&) = delete;
    ControlView& operator=(const ControlView&) = delete;

    explicit operator bool() const { return state_ != nullptr; }
    bool enabled() const { return state_ && InterlockedCompareExchange(&state_->enabled, 0, 0); }
    bool single_char() const {
        return state_ && InterlockedCompareExchange(&state_->single_char, 0, 0);
    }
    bool insert_enabled() const {
        return state_ && InterlockedCompareExchange(&state_->insert_enabled, 0, 0);
    }
    bool translate_enabled() const {
        return state_ && InterlockedCompareExchange(&state_->translate_enabled, 0, 0);
    }
    bool track_raw() const {
        return state_ && InterlockedCompareExchange(&state_->track_raw, 0, 0);
    }
    bool alias_enabled() const {
        return state_ && InterlockedCompareExchange(&state_->alias_enabled, 0, 0);
    }
    bool composition_active() const {
        return state_ && InterlockedCompareExchange(&state_->composition_active, 0, 0);
    }
    bool skip_next() const {
        return state_ && InterlockedCompareExchange(&state_->skip_next, 0, 0);
    }
    LONG active_seq() const {
        return state_ ? InterlockedCompareExchange(&state_->active_seq, 0, 0) : 0;
    }
    LONG cache_ready_seq() const {
        return state_ ? InterlockedCompareExchange(&state_->cache_ready_seq, 0, 0) : 0;
    }
    LONG candidate_ready_seq() const {
        return state_ ? InterlockedCompareExchange(&state_->candidate_ready_seq, 0, 0) : 0;
    }
    std::string candidate_ready_code() const {
        if (!state_) {
            return {};
        }
        return std::string(state_->candidate_ready_code);
    }
    std::string cache_code() const {
        if (!state_) {
            return {};
        }
        return std::string(state_->cache_code);
    }
    LONG foreground_pid() const {
        return state_ ? InterlockedCompareExchange(&state_->foreground_pid, 0, 0) : 0;
    }
    void ClearSkipNext() {
        if (state_) {
            InterlockedExchange(&state_->skip_next, 0);
        }
    }
    void SetCacheReady(const std::string& code, LONG sequence) {
        if (!state_) {
            return;
        }
        const std::size_t length = code.size() < 63 ? code.size() : 63;
        std::memcpy(state_->cache_code, code.data(), length);
        state_->cache_code[length] = '\0';
        InterlockedExchange(&state_->cache_ready_seq, sequence);
    }
    void SetCandidateReady(const std::string& code, LONG sequence) {
        if (!state_) {
            return;
        }
        const std::size_t length = code.size() < 63 ? code.size() : 63;
        std::memcpy(state_->candidate_ready_code, code.data(), length);
        state_->candidate_ready_code[length] = '\0';
        InterlockedExchange(&state_->candidate_ready_seq, sequence);
    }
    void SetCompositionActive(bool active) {
        if (state_) {
            InterlockedExchange(&state_->composition_active, active ? 1 : 0);
        }
    }
    LONG service_hook_result() const {
        return state_ ? InterlockedCompareExchange(&state_->service_hook_result, 0, 0) : -1;
    }
    void SetServiceHookResult(LONG value) {
        if (state_) {
            InterlockedExchange(&state_->service_hook_result, value);
        }
    }
    LONG service_calls() const {
        return state_ ? InterlockedCompareExchange(&state_->service_calls, 0, 0) : 0;
    }
    LONG service_inserts() const {
        return state_ ? InterlockedCompareExchange(&state_->service_inserts, 0, 0) : 0;
    }
    void AddServiceCall() {
        if (state_) {
            InterlockedIncrement(&state_->service_calls);
        }
    }
    void AddServiceInsert(LONG count) {
        if (state_) {
            InterlockedAdd(&state_->service_inserts, count);
        }
    }
    LONG last_call_ms() const {
        return state_ ? InterlockedCompareExchange(&state_->last_call_ms, 0, 0) : 0;
    }
    LONG last_insert_ms() const {
        return state_ ? InterlockedCompareExchange(&state_->last_insert_ms, 0, 0) : 0;
    }
    void MarkCall() {
        if (state_) {
            InterlockedExchange(&state_->last_call_ms, static_cast<LONG>(GetTickCount()));
        }
    }
    void MarkInsert() {
        if (state_) {
            InterlockedExchange(&state_->last_insert_ms, static_cast<LONG>(GetTickCount()));
        }
    }
    LONG exit_probe_calls() const {
        return state_ ? InterlockedCompareExchange(&state_->exit_probe_calls, 0, 0) : 0;
    }
    LONG64 exit_probe_ptr() const {
        return state_ ? InterlockedCompareExchange64(&state_->exit_probe_ptr, 0, 0) : 0;
    }
    void SetExitProbePtr(LONG64 value) {
        if (state_) {
            InterlockedExchange64(&state_->exit_probe_ptr, value);
        }
    }
    std::string commit_word() const {
        if (!state_) {
            return {};
        }
        const LONG length = InterlockedCompareExchange(&state_->commit_len, 0, 0);
        if (length <= 0 || length > 63) {
            return {};
        }
        return std::string(state_->commit_word, static_cast<std::size_t>(length));
    }
    void SetCommitWord(const std::string& word) {
        if (!state_) {
            return;
        }
        const std::size_t length = word.size() < 63 ? word.size() : 63;
        std::memcpy(state_->commit_word, word.data(), length);
        state_->commit_word[length] = '\0';
        InterlockedExchange(&state_->commit_len, static_cast<LONG>(length));
    }
    // Raw 小鹤 keystrokes published by the client translator. Empty when the
    // client is not translating (e.g. doubao is left in double-pinyin mode).
    std::string raw_keys() const {
        if (!state_) {
            return {};
        }
        const LONG length = InterlockedCompareExchange(&state_->raw_len, 0, 0);
        if (length <= 0 || length > 63) {
            return {};
        }
        return std::string(state_->raw_keys, static_cast<std::size_t>(length));
    }
    LONG raw_seq() const {
        return state_ ? InterlockedCompareExchange(&state_->raw_seq, 0, 0) : 0;
    }
    void Toggle() { InterlockedXor(&state_->enabled, 1); }
    void ToggleSingleChar() { InterlockedXor(&state_->single_char, 1); }

private:
    ControlState* state_ = nullptr;
};

// Writable view used by the client to publish the raw keystroke buffer.
class ControlPublisher {
public:
    ControlPublisher() {
        if (!LoaderIsRunning()) {
            return;
        }
        HANDLE mapping = OpenFileMappingW(FILE_MAP_WRITE, FALSE, kControlMapping);
        if (mapping) {
            state_ = static_cast<ControlState*>(
                MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, sizeof(ControlState)));
            CloseHandle(mapping);
        }
    }

    ~ControlPublisher() {
        if (state_) {
            UnmapViewOfFile(state_);
        }
    }

    ControlPublisher(const ControlPublisher&) = delete;
    ControlPublisher& operator=(const ControlPublisher&) = delete;

    explicit operator bool() const { return state_ != nullptr; }

    void SetRawKeys(const std::string& keys) {
        if (!state_) {
            return;
        }
        const std::size_t length = keys.size() < 63 ? keys.size() : 63;
        std::memcpy(state_->raw_keys, keys.data(), length);
        state_->raw_keys[length] = '\0';
        const LONG sequence = InterlockedIncrement(&state_->raw_seq);
        InterlockedExchange(&state_->raw_len, static_cast<LONG>(length));
        InterlockedExchange(&state_->active_seq, sequence);
    }

    void SetCompositionActive(bool active) {
        if (state_) {
            InterlockedExchange(&state_->composition_active, active ? 1 : 0);
        }
    }

private:
    ControlState* state_ = nullptr;
};

}  // namespace doubao_table
