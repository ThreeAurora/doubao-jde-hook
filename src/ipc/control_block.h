#pragma once

#ifdef _WIN32
#include "core/reset_queue.h"
#include "target/patch_verify.h"

#include <windows.h>

#include <cstddef>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace doubao_table::ipc {

inline constexpr wchar_t kLoaderMutex[] = L"Local\\DoubaoTableHook.Loader";
inline constexpr wchar_t kTrayMutex[] = L"Local\\DoubaoTableHook.Tray";
inline constexpr wchar_t kResetQueueMutex[] = L"Local\\DoubaoTableHook.ResetQueue";
inline constexpr wchar_t kControlMapping[] = L"Local\\DoubaoTableHook.Control";
inline constexpr LONG kProtocolVersion = 7;

// Tear-free cross-process fixed-size string slot protected by a seqlock.
template <std::size_t Capacity>
struct SeqlockText {
    volatile LONG version;  // odd while writing, even when stable
    volatile LONG length;
    char data[Capacity];

    void Write(std::string_view text) {
        const std::size_t clamped = text.size() < (Capacity - 1) ? text.size() : (Capacity - 1);
        InterlockedIncrement(&version);  // becomes odd
        MemoryBarrier();
        if (clamped > 0) {
            std::memcpy(data, text.data(), clamped);
        }
        data[clamped] = '\0';
        InterlockedExchange(&length, static_cast<LONG>(clamped));
        MemoryBarrier();
        InterlockedIncrement(&version);  // becomes even
    }

    std::string Read() const {
        for (int attempt = 0; attempt < 8; ++attempt) {
            const LONG v1 = InterlockedCompareExchange(const_cast<volatile LONG*>(&version), 0, 0);
            if ((v1 & 1) != 0) {
                YieldProcessor();
                continue;
            }
            MemoryBarrier();
            const LONG len = InterlockedCompareExchange(const_cast<volatile LONG*>(&length), 0, 0);
            char copy[Capacity]{};
            const std::size_t clamped =
                (len > 0 && static_cast<std::size_t>(len) < Capacity) ? static_cast<std::size_t>(len) : 0;
            if (clamped > 0) {
                std::memcpy(copy, data, clamped);
            }
            MemoryBarrier();
            const LONG v2 = InterlockedCompareExchange(const_cast<volatile LONG*>(&version), 0, 0);
            if (v1 == v2) {
                return std::string(copy, clamped);
            }
        }
        return {};
    }
};

// Tear-free cross-process slot carrying Service's dynamically verified interface contract.
struct SeqlockProfile {
    volatile LONG version;  // odd while writing, even when stable
    volatile LONG verified;
    volatile LONG pid;
    volatile LONG strategy;
    volatile LONG native_selection;
    volatile LONG count_call_offset;
    volatile LONG64 hook_site_rva;
    volatile LONG64 candidate_count_rva;

    void Write(const target::ResolvedProfileSnapshot& snap) {
        InterlockedIncrement(&version);
        MemoryBarrier();
        InterlockedExchange(&verified, snap.verified ? 1 : 0);
        InterlockedExchange(&pid, static_cast<LONG>(snap.pid));
        InterlockedExchange(&strategy, static_cast<LONG>(snap.strategy));
        InterlockedExchange(&native_selection, snap.native_selection ? 1 : 0);
        InterlockedExchange(&count_call_offset, static_cast<LONG>(snap.count_call_offset));
        InterlockedExchange64(&hook_site_rva, static_cast<LONG64>(snap.hook_site_rva));
        InterlockedExchange64(&candidate_count_rva, static_cast<LONG64>(snap.candidate_count_rva));
        MemoryBarrier();
        InterlockedIncrement(&version);
    }

    bool Read(target::ResolvedProfileSnapshot& out) const {
        for (int attempt = 0; attempt < 8; ++attempt) {
            const LONG v1 = InterlockedCompareExchange(const_cast<volatile LONG*>(&version), 0, 0);
            if ((v1 & 1) != 0) {
                YieldProcessor();
                continue;
            }
            MemoryBarrier();
            target::ResolvedProfileSnapshot copy;
            copy.verified = InterlockedCompareExchange(
                                const_cast<volatile LONG*>(&verified), 0, 0) != 0;
            copy.pid = static_cast<std::uint32_t>(
                InterlockedCompareExchange(const_cast<volatile LONG*>(&pid), 0, 0));
            copy.strategy = static_cast<std::int32_t>(
                InterlockedCompareExchange(const_cast<volatile LONG*>(&strategy), 0, 0));
            copy.native_selection = InterlockedCompareExchange(
                                        const_cast<volatile LONG*>(&native_selection), 0, 0) != 0;
            copy.count_call_offset = static_cast<std::size_t>(
                InterlockedCompareExchange(const_cast<volatile LONG*>(&count_call_offset), 0, 0));
            copy.hook_site_rva = static_cast<std::size_t>(
                InterlockedCompareExchange64(const_cast<volatile LONG64*>(&hook_site_rva), 0, 0));
            copy.candidate_count_rva = static_cast<std::size_t>(
                InterlockedCompareExchange64(
                    const_cast<volatile LONG64*>(&candidate_count_rva), 0, 0));
            MemoryBarrier();
            const LONG v2 = InterlockedCompareExchange(const_cast<volatile LONG*>(&version), 0, 0);
            if (v1 == v2) {
                out = copy;
                return true;
            }
        }
        return false;
    }
};

// Minimal, cleaned-up shared memory state between Loader, Client Hook, and Service Hook.
// All obsolete full-pinyin rewrite / probe fields from v6.1 have been removed.
struct ControlBlock {
    volatile LONG protocol_version;

    // Runtime feature toggles (owned by loader, read by client & service).
    volatile LONG insert_enabled;
    volatile LONG single_char;
    volatile LONG alias_enabled;
    volatile LONG full_pinyin_bridge;

    // Active raw keystroke buffer (written by loader keyboard processor).
    volatile LONG raw_seq;
    volatile LONG active_seq;
    volatile LONG composition_generation;
    SeqlockText<64> raw_keys;

    // Handshake for 4-code native candidate caching (written by service, read by loader).
    volatile LONG cache_ready_seq;
    SeqlockText<64> cache_code;

    // Acknowledgement that service built candidates for a raw sequence (written by service).
    volatile LONG candidate_ready_seq;
    SeqlockText<64> candidate_ready_code;

    // Foreground context (foreground_pid by loader; composition_active & mutex-protected
    // external reset queue written by client TSF hooks).
    volatile LONG foreground_pid;
    volatile LONG composition_active;
    core::ResetQueueData external_resets;

    // Service health & diagnostics telemetry (written by service, read by loader).
    volatile LONG service_hook_result;
    volatile LONG service_calls;
    volatile LONG service_inserts;
    volatile LONG last_call_ms;
    volatile LONG last_insert_ms;
    SeqlockProfile resolved_profile;
};

// The loader owns kLoaderMutex for the lifetime of the session.
// If the loader exits or crashes, the service immediately stops inserting.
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

// Client view used by Service Hook and Client Hook.
class ControlView {
public:
    ControlView() {
        if (!LoaderIsRunning()) {
            return;
        }
        HANDLE mapping = OpenFileMappingW(FILE_MAP_WRITE, FALSE, kControlMapping);
        if (!mapping) {
            return;
        }
        auto* view = static_cast<ControlBlock*>(
            MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, sizeof(ControlBlock)));
        CloseHandle(mapping);
        if (view &&
            InterlockedCompareExchange(&view->protocol_version, 0, 0) == kProtocolVersion) {
            state_ = view;
            reset_mutex_ = OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, kResetQueueMutex);
        } else if (view) {
            UnmapViewOfFile(view);
        }
    }

    ~ControlView() {
        if (reset_mutex_) {
            CloseHandle(reset_mutex_);
        }
        if (state_) {
            UnmapViewOfFile(state_);
        }
    }

    ControlView(const ControlView&) = delete;
    ControlView& operator=(const ControlView&) = delete;

    explicit operator bool() const { return state_ != nullptr; }

    bool insert_enabled() const {
        return state_ && InterlockedCompareExchange(&state_->insert_enabled, 0, 0) != 0;
    }
    bool single_char() const {
        return state_ && InterlockedCompareExchange(&state_->single_char, 0, 0) != 0;
    }
    bool alias_enabled() const {
        return state_ && InterlockedCompareExchange(&state_->alias_enabled, 0, 0) != 0;
    }
    bool full_pinyin_bridge() const {
        return state_ && InterlockedCompareExchange(&state_->full_pinyin_bridge, 0, 0) != 0;
    }
    bool composition_active() const {
        return state_ && InterlockedCompareExchange(&state_->composition_active, 0, 0) != 0;
    }
    LONG raw_seq() const {
        return state_ ? InterlockedCompareExchange(&state_->raw_seq, 0, 0) : 0;
    }
    LONG active_seq() const {
        return state_ ? InterlockedCompareExchange(&state_->active_seq, 0, 0) : 0;
    }
    LONG composition_generation() const {
        return state_ ? InterlockedCompareExchange(&state_->composition_generation, 0, 0) : 0;
    }
    LONG foreground_pid() const {
        return state_ ? InterlockedCompareExchange(&state_->foreground_pid, 0, 0) : 0;
    }
    LONG service_hook_result() const {
        return state_ ? InterlockedCompareExchange(&state_->service_hook_result, 0, 0) : -1;
    }
    std::string raw_keys() const { return state_ ? state_->raw_keys.Read() : std::string(); }

    void SetCompositionActive(bool active) {
        if (state_) {
            InterlockedExchange(&state_->composition_active, active ? 1 : 0);
        }
    }
    void RequestExternalReset(DWORD pid, LONG64 hwnd_value) {
        if (!state_ || !reset_mutex_) {
            return;
        }
        const DWORD wait = WaitForSingleObject(reset_mutex_, 10);
        if (wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED) {
            return;
        }
        if (wait == WAIT_ABANDONED) {
            core::ResetQueueSanitizeAfterAbandon(state_->external_resets);
        }
        core::ResetQueuePush(state_->external_resets, static_cast<std::uint32_t>(pid),
                             static_cast<std::uint64_t>(hwnd_value));
        ReleaseMutex(reset_mutex_);
    }
    void SetCacheReady(std::string_view code, LONG sequence) {
        if (!state_) {
            return;
        }
        state_->cache_code.Write(code);
        InterlockedExchange(&state_->cache_ready_seq, sequence);
    }
    void SetCandidateReady(std::string_view code, LONG sequence) {
        if (!state_) {
            return;
        }
        state_->candidate_ready_code.Write(code);
        InterlockedExchange(&state_->candidate_ready_seq, sequence);
    }
    void SetServiceHookResult(LONG value) {
        if (state_) {
            InterlockedExchange(&state_->service_hook_result, value);
        }
    }
    void PublishResolvedProfile(const target::ResolvedProfileSnapshot& snap) {
        if (state_) {
            state_->resolved_profile.Write(snap);
        }
    }
    void MarkServiceCall() {
        if (state_) {
            InterlockedIncrement(&state_->service_calls);
            InterlockedExchange(&state_->last_call_ms, static_cast<LONG>(GetTickCount()));
        }
    }
    void MarkServiceInsert(LONG count) {
        if (state_) {
            InterlockedAdd(&state_->service_inserts, count);
            InterlockedExchange(&state_->last_insert_ms, static_cast<LONG>(GetTickCount()));
        }
    }

private:
    ControlBlock* state_ = nullptr;
    HANDLE reset_mutex_ = nullptr;
};

// Owner view held exclusively by the Loader process.
class ControlOwner {
public:
    bool Start(DWORD& error_out) {
        error_out = ERROR_SUCCESS;
        owner_ = CreateMutexW(nullptr, FALSE, kLoaderMutex);
        if (!owner_) {
            error_out = GetLastError();
            return false;
        }
        const DWORD wait = WaitForSingleObject(owner_, 0);
        owns_mutex_ = wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED;
        if (!owns_mutex_) {
            error_out = wait == WAIT_TIMEOUT ? ERROR_ALREADY_EXISTS : GetLastError();
            return false;
        }
        reset_mutex_ = CreateMutexW(nullptr, FALSE, kResetQueueMutex);
        if (!reset_mutex_) {
            error_out = GetLastError();
            return false;
        }
        mapping_ = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0,
                                      sizeof(ControlBlock), kControlMapping);
        if (!mapping_) {
            error_out = GetLastError();
            return false;
        }
        state_ = static_cast<ControlBlock*>(
            MapViewOfFile(mapping_, FILE_MAP_WRITE, 0, 0, sizeof(ControlBlock)));
        if (!state_) {
            error_out = GetLastError();
            return false;
        }
        std::memset(state_, 0, sizeof(ControlBlock));
        core::ResetQueueInit(state_->external_resets);
        InterlockedExchange(&state_->protocol_version, kProtocolVersion);
        InterlockedExchange(&state_->insert_enabled, 1);
        InterlockedExchange(&state_->alias_enabled, 1);
        return true;
    }

    ~ControlOwner() {
        if (state_) {
            UnmapViewOfFile(state_);
        }
        if (mapping_) {
            CloseHandle(mapping_);
        }
        if (reset_mutex_) {
            CloseHandle(reset_mutex_);
        }
        if (owns_mutex_) {
            ReleaseMutex(owner_);
        }
        if (owner_) {
            CloseHandle(owner_);
        }
    }

    ControlOwner() = default;
    ControlOwner(const ControlOwner&) = delete;
    ControlOwner& operator=(const ControlOwner&) = delete;

    explicit operator bool() const { return state_ != nullptr; }

    void SetInsertEnabled(bool enabled) {
        if (state_) {
            InterlockedExchange(&state_->insert_enabled, enabled ? 1 : 0);
        }
    }
    void SetSingleChar(bool enabled) {
        if (state_) {
            InterlockedExchange(&state_->single_char, enabled ? 1 : 0);
        }
    }
    void SetAliasEnabled(bool enabled) {
        if (state_) {
            InterlockedExchange(&state_->alias_enabled, enabled ? 1 : 0);
        }
    }
    void SetFullPinyinBridge(bool enabled) {
        if (state_) {
            InterlockedExchange(&state_->full_pinyin_bridge, enabled ? 1 : 0);
        }
    }
    bool FullPinyinBridge() const {
        return state_ && InterlockedCompareExchange(&state_->full_pinyin_bridge, 0, 0) != 0;
    }
    void SetForegroundPid(DWORD pid) {
        if (state_) {
            InterlockedExchange(&state_->foreground_pid, static_cast<LONG>(pid));
        }
    }

    LONG PublishRawKeys(std::string_view keys) {
        if (!state_) {
            return 0;
        }
        state_->raw_keys.Write(keys);
        const LONG seq = InterlockedIncrement(&state_->raw_seq);
        InterlockedExchange(&state_->active_seq, seq);
        return seq;
    }
    LONG BumpCompositionGeneration() {
        return state_ ? InterlockedIncrement(&state_->composition_generation) : 0;
    }
    LONG CompositionGeneration() const {
        return state_ ? InterlockedCompareExchange(&state_->composition_generation, 0, 0) : 0;
    }

    bool ReadFlags(bool& single_char, bool& disabled) const {
        if (!state_) {
            return false;
        }
        single_char = InterlockedCompareExchange(&state_->single_char, 0, 0) != 0;
        disabled = InterlockedCompareExchange(&state_->insert_enabled, 0, 0) == 0;
        return true;
    }

    bool CompositionActive() const {
        return state_ && InterlockedCompareExchange(&state_->composition_active, 0, 0) != 0;
    }
    std::vector<core::ExternalResetEvent> DrainExternalResets(std::int32_t& cursor_seq) const {
        if (!state_ || !reset_mutex_) {
            return {};
        }
        // Short 5ms wait keeps WH_KEYBOARD_LL responsive; on timeout we simply
        // retry on the next keystroke without losing queued events.
        const DWORD wait = WaitForSingleObject(reset_mutex_, 5);
        if (wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED) {
            return {};
        }
        if (wait == WAIT_ABANDONED) {
            core::ResetQueueSanitizeAfterAbandon(state_->external_resets);
        }
        auto events = core::ResetQueueDrain(state_->external_resets, cursor_seq);
        ReleaseMutex(reset_mutex_);
        return events;
    }
    LONG RawSeq() const {
        return state_ ? InterlockedCompareExchange(&state_->raw_seq, 0, 0) : 0;
    }
    LONG CacheReadySeq() const {
        return state_ ? InterlockedCompareExchange(&state_->cache_ready_seq, 0, 0) : 0;
    }
    std::string CacheCode() const { return state_ ? state_->cache_code.Read() : std::string(); }
    LONG CandidateReadySeq() const {
        return state_ ? InterlockedCompareExchange(&state_->candidate_ready_seq, 0, 0) : 0;
    }
    std::string CandidateReadyCode() const {
        return state_ ? state_->candidate_ready_code.Read() : std::string();
    }
    LONG ServiceHookResult() const {
        return state_ ? InterlockedCompareExchange(&state_->service_hook_result, 0, 0) : -1;
    }
    bool ReadResolvedProfile(target::ResolvedProfileSnapshot& out) const {
        return state_ && state_->resolved_profile.Read(out);
    }
    LONG ServiceCalls() const {
        return state_ ? InterlockedCompareExchange(&state_->service_calls, 0, 0) : 0;
    }
    LONG ServiceInserts() const {
        return state_ ? InterlockedCompareExchange(&state_->service_inserts, 0, 0) : 0;
    }
    LONG LastCallMs() const {
        return state_ ? InterlockedCompareExchange(&state_->last_call_ms, 0, 0) : 0;
    }
    LONG LastInsertMs() const {
        return state_ ? InterlockedCompareExchange(&state_->last_insert_ms, 0, 0) : 0;
    }

private:
    HANDLE owner_ = nullptr;
    HANDLE reset_mutex_ = nullptr;
    HANDLE mapping_ = nullptr;
    ControlBlock* state_ = nullptr;
    bool owns_mutex_ = false;
};

}  // namespace doubao_table::ipc
#endif
