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

private:
    ControlState* state_ = nullptr;
};

}  // namespace doubao_table
