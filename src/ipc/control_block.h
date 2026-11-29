#pragma once

#ifdef _WIN32
#include "core/composition_state.h"
#include "core/diag_ring.h"
#include "core/reset_queue.h"
#include "target/patch_verify.h"

#include <windows.h>
#include <sddl.h>

#include <cstddef>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace doubao_table::ipc {

inline constexpr wchar_t kLoaderMutex[] = L"Local\\DoubaoTableHook.Loader";
inline constexpr wchar_t kTrayMutex[] = L"Local\\DoubaoTableHook.Tray";
inline constexpr wchar_t kResetQueueMutex[] = L"Local\\DoubaoTableHook.ResetQueue.v9";
inline constexpr wchar_t kServiceStateMutex[] = L"Local\\DoubaoTableHook.ServiceState.v9";
inline constexpr wchar_t kControlMapping[] = L"Local\\DoubaoTableHook.Control.v9";
inline constexpr LONG kProtocolVersion = static_cast<LONG>(core::kIpcProtocolVersion);
inline constexpr LONG kTraceEnabledEpochBit = 1;
inline constexpr LONG kControlMagic = 0x39484244;

inline LONG ReadLong(const volatile LONG& word) {
    return InterlockedCompareExchange(const_cast<volatile LONG*>(&word), 0, 0);
}

inline LONG64 ReadLong64(const volatile LONG64& word) {
    return InterlockedCompareExchange64(const_cast<volatile LONG64*>(&word), 0, 0);
}

class LastErrorGuard {
public:
    LastErrorGuard() noexcept : error_(GetLastError()) {}
    ~LastErrorGuard() { SetLastError(error_); }

private:
    DWORD error_;
};

// Tear-free cross-process fixed-size string slot protected by a seqlock.
template <std::size_t Capacity, typename Char = char>
struct SeqlockText {
    volatile LONG version;  // odd while writing, even when stable
    volatile LONG length;
    Char data[Capacity];

    void Write(std::basic_string_view<Char> text) {
        const std::size_t clamped = text.size() < (Capacity - 1) ? text.size() : (Capacity - 1);
        InterlockedIncrement(&version);  // becomes odd
        MemoryBarrier();
        if (clamped > 0) {
            std::memcpy(data, text.data(), clamped * sizeof(Char));
        }
        data[clamped] = Char{};
        InterlockedExchange(&length, static_cast<LONG>(clamped));
        MemoryBarrier();
        InterlockedIncrement(&version);  // becomes even
    }

    std::basic_string<Char> Read() const {
        core::IpcReadStatus status;
        return Read(status);
    }
    std::basic_string<Char> Read(core::IpcReadStatus& status, unsigned* attempts = nullptr,
                                 LONG* observed_version = nullptr) const {
        for (int attempt = 0; attempt < 8; ++attempt) {
            const LONG v1 = InterlockedCompareExchange(const_cast<volatile LONG*>(&version), 0, 0);
            if (attempts) {
                *attempts = static_cast<unsigned>(attempt + 1);
            }
            if (observed_version) {
                *observed_version = v1;
            }
            if ((v1 & 1) != 0) {
                YieldProcessor();
                continue;
            }
            MemoryBarrier();
            const LONG len = InterlockedCompareExchange(const_cast<volatile LONG*>(&length), 0, 0);
            Char copy[Capacity];
            const std::size_t clamped = (len > 0 && static_cast<std::size_t>(len) < Capacity)
                                            ? static_cast<std::size_t>(len)
                                            : 0;
            if (clamped > 0) {
                std::memcpy(copy, data, clamped * sizeof(Char));
            }
            MemoryBarrier();
            const LONG v2 = InterlockedCompareExchange(const_cast<volatile LONG*>(&version), 0, 0);
            if (v1 == v2) {
                status = len == 0 ? core::IpcReadStatus::ValidEmpty
                                  : (clamped ? core::IpcReadStatus::Ok
                                             : core::IpcReadStatus::InvalidLength);
                return std::basic_string<Char>(copy, clamped);
            }
        }
        status = core::IpcReadStatus::BusyExhausted;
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
            copy.verified =
                InterlockedCompareExchange(const_cast<volatile LONG*>(&verified), 0, 0) != 0;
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
            copy.candidate_count_rva = static_cast<std::size_t>(InterlockedCompareExchange64(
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
    SeqlockText<64> raw_keys;

    // Handshake for 4-code native candidate caching (written by service, read by loader).
    volatile LONG cache_ready_seq;
    SeqlockText<64> cache_code;

    // Acknowledgement that service built candidates for a raw sequence (written by service).
    volatile LONG candidate_ready_seq;
    SeqlockText<64> candidate_ready_code;

    // Loader publishes the foreground identity and raw under foreground_version.
    // The low bit of composition_state is active; the remaining bits hold the
    // generation. A Client can update the bit only for the generation it observed.
    volatile LONG foreground_version;
    volatile LONG foreground_pid;
    volatile LONG foreground_tid;
    alignas(8) volatile LONG64 foreground_hwnd;
    alignas(8) volatile LONG64 composition_state;
    core::ResetQueueData external_resets;

    // Service health & diagnostics telemetry (written by service, read by loader).
    volatile LONG service_hook_result;
    volatile LONG service_calls;
    volatile LONG service_inserts;
    volatile LONG last_call_ms;
    volatile LONG last_insert_ms;
    SeqlockProfile resolved_profile;

    // Keep the Phase 1 business fields at their existing v8 offsets. The
    // diagnostics extension is validated independently by Phase 2 views.
    volatile LONG magic;
    volatile LONG mapping_size;
    volatile LONG header_size_and_schema;
    alignas(8) volatile LONG64 session_id;
    alignas(8) volatile LONG64 qpc_origin;
    alignas(8) volatile LONG64 qpc_frequency;
    volatile LONG diag_config_epoch;
    volatile LONG diag_trace_enabled;

    alignas(8) volatile LONG64 ll_enters;
    alignas(8) volatile LONG64 ll_exits;
    alignas(8) volatile LONG64 raw_publishes;
    alignas(8) volatile LONG64 non_empty_raw_publishes;
    alignas(8) volatile LONG64 service_local_entries;
    alignas(8) volatile LONG64 client_key_messages;
    volatile LONG diag_roles_seen;
    volatile LONG diag_drop_local;
    volatile LONG diag_external_enabled;

    alignas(8) volatile LONG64 selected_service_creation;
    volatile LONG selected_service_pid;
    volatile LONG service_inventory_count;
    volatile LONG service_inventory_version;

    // Keep slot ownership across Loader replacement while this mapping survives.
    // Old READY records are released by the new consumer and rejected by session ID.
    core::DiagTransportPool diag_pool;

    // The Loader sets this before publishing the session. Allow room for the
    // cache subdirectory appended to LOCALAPPDATA.
    SeqlockText<MAX_PATH + 64, wchar_t> data_dir;
};
static_assert(std::is_trivially_copyable_v<ControlBlock>);
static_assert(offsetof(ControlBlock, insert_enabled) == 4);
static_assert(offsetof(ControlBlock, external_resets) == 280);
static_assert(offsetof(ControlBlock, magic) == 1896 && alignof(ControlBlock) == 8);

inline bool TryEmitDiag(ControlBlock* state, core::DiagEvent event,
                        std::uint64_t expected_session) noexcept {
    if (!state || ReadLong(state->protocol_version) != kProtocolVersion ||
        static_cast<std::uint64_t>(ReadLong64(state->session_id)) != expected_session) {
        return false;
    }
    event.session_id = expected_session;
    event.config_epoch = static_cast<std::uint32_t>(ReadLong(state->diag_config_epoch));
    if (event.config_epoch & 1u) {
        event.flags |= core::kDiagFlagTraceEnabled;
    } else if (event.level == core::DiagLevel::Trace) {
        return true;
    }
    return state->diag_pool.TryPush(event);
}

struct IpcViewResult {
    core::IpcFailStage stage = core::IpcFailStage::None;
    DWORD error = ERROR_SUCCESS;
    DWORD wait = WAIT_FAILED;
    LONG version = 0;
};

struct RawReadResult {
    std::string text;
    LONG seq = 0;
    std::uint64_t generation = 0;
    core::IpcReadStatus status = core::IpcReadStatus::BusyExhausted;
    unsigned attempts = 0;
    LONG version = 0;
    bool coherent = false;
};

struct ResetIpcResult {
    DWORD wait = WAIT_FAILED;
    DWORD error = ERROR_SUCCESS;
    std::uint64_t waited_ticks = 0;
    std::uint32_t count_before = 0;
    std::uint32_t count_after = 0;
    std::uint32_t head_before = 0;
    std::uint32_t head_after = 0;
    core::ResetPushResult push{};
};

inline std::uint64_t IpcClockNow() noexcept {
    LARGE_INTEGER value{};
    QueryPerformanceCounter(&value);
    return static_cast<std::uint64_t>(value.QuadPart);
}

inline LONG64 ReadCompositionState(ControlBlock& state) {
    return InterlockedCompareExchange64(&state.composition_state, 0, 0);
}

inline std::uint64_t CompositionGeneration(LONG64 state) {
    return static_cast<std::uint64_t>(state) >> 1;
}

enum class ControlViewAccess {
    Client,
    Service
};

// Client view used by Service Hook and Client Hook.
class ControlView {
public:
    explicit ControlView(ControlViewAccess access = ControlViewAccess::Client) noexcept {
        LastErrorGuard guard;
        HANDLE owner = OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, kLoaderMutex);
        if (!owner) {
            result_.stage = core::IpcFailStage::LoaderMutexOpen;
            result_.error = GetLastError();
            return;
        }
        result_.wait = WaitForSingleObject(owner, 0);
        if (result_.wait != WAIT_TIMEOUT) {
            result_.stage = core::IpcFailStage::LoaderWait;
            if (result_.wait == WAIT_FAILED) {
                result_.error = GetLastError();
            }
            if (result_.wait == WAIT_OBJECT_0 || result_.wait == WAIT_ABANDONED) {
                ReleaseMutex(owner);
            }
        }
        CloseHandle(owner);
        if (result_.stage != core::IpcFailStage::None) {
            return;
        }
        HANDLE mapping = OpenFileMappingW(FILE_MAP_WRITE, FALSE, kControlMapping);
        if (!mapping) {
            result_.stage = core::IpcFailStage::MappingOpen;
            result_.error = GetLastError();
            return;
        }
        auto* view = static_cast<ControlBlock*>(
            MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, sizeof(ControlBlock)));
        if (!view) {
            result_.error = GetLastError();
        }
        CloseHandle(mapping);
        if (!view) {
            result_.stage = core::IpcFailStage::ViewMap;
            return;
        }
        result_.version = ReadLong(view->protocol_version);
        session_ = static_cast<std::uint64_t>(ReadLong64(view->session_id));
        constexpr LONG header =
            (static_cast<LONG>(offsetof(ControlBlock, ll_enters)) << 16) | core::kDiagSchema;
        if (result_.version != kProtocolVersion || ReadLong(view->magic) != kControlMagic ||
            ReadLong(view->header_size_and_schema) != header ||
            ReadLong(view->mapping_size) != static_cast<LONG>(sizeof(ControlBlock)) || !session_ ||
            ReadLong(view->protocol_version) != kProtocolVersion ||
            static_cast<std::uint64_t>(ReadLong64(view->session_id)) != session_) {
            result_.stage = core::IpcFailStage::Version;
            result_.error = ERROR_REVISION_MISMATCH;
            UnmapViewOfFile(view);
            return;
        }
        state_ = view;
        reset_mutex_ = OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, kResetQueueMutex);
        if (!reset_mutex_) {
            result_.stage = core::IpcFailStage::ResetMutexOpen;
            result_.error = GetLastError();
        }
        if (access == ControlViewAccess::Service) {
            service_mutex_ =
                OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, kServiceStateMutex);
            if (!service_mutex_ && result_.stage == core::IpcFailStage::None) {
                result_.stage = core::IpcFailStage::ServiceMutexOpen;
                result_.error = GetLastError();
            }
        }
    }

    ~ControlView() {
        LastErrorGuard guard;
        if (service_mutex_) {
            CloseHandle(service_mutex_);
        }
        if (reset_mutex_) {
            CloseHandle(reset_mutex_);
        }
        if (state_) {
            UnmapViewOfFile(state_);
        }
    }

    ControlView(const ControlView&) = delete;
    ControlView& operator=(const ControlView&) = delete;

    explicit operator bool() const { return IsCurrent(); }

    bool IsCurrent() const noexcept {
        return state_ && ReadLong(state_->protocol_version) == kProtocolVersion &&
               static_cast<std::uint64_t>(ReadLong64(state_->session_id)) == session_;
    }
    bool TryEmitDiag(const core::DiagEvent& event) const noexcept {
        return state_ && ReadLong(state_->diag_external_enabled) &&
               ipc::TryEmitDiag(state_, event, session_);
    }
    bool CanPushReset() const noexcept { return reset_mutex_ && IsCurrent(); }
    const IpcViewResult& view_result() const noexcept { return result_; }
    std::uint64_t session_id() const noexcept { return session_; }
    std::wstring ReadDataDirectory() const {
        if (IsCurrent()) {
            auto dir = state_->data_dir.Read();
            if (IsCurrent()) {
                return dir;
            }
        }
        return {};
    }
    std::uint64_t qpc_frequency() const noexcept {
        return state_ ? static_cast<std::uint64_t>(ReadLong64(state_->qpc_frequency)) : 0;
    }
    bool trace_enabled() const noexcept {
        return IsCurrent() && (ReadLong(state_->diag_config_epoch) & kTraceEnabledEpochBit);
    }
    bool TakeDiagFlush() const noexcept {
        if (diag_flushed_ || !IsCurrent()) {
            return false;
        }
        diag_flushed_ = true;
        return true;
    }
    void NoteDiagCoverage(core::DiagRole role, LONG drops) const noexcept {
        if (!IsCurrent()) {
            return;
        }
        InterlockedOr(&state_->diag_roles_seen, static_cast<LONG>(core::DiagRoleBit(role)));
        if (drops) {
            InterlockedAdd(&state_->diag_drop_local, drops);
        }
    }
    void MarkClientKeyMessage() const {
        if (IsCurrent()) {
            InterlockedIncrement64(&state_->client_key_messages);
        }
    }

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
    LONG raw_seq() const { return state_ ? InterlockedCompareExchange(&state_->raw_seq, 0, 0) : 0; }
    LONG active_seq() const {
        return state_ ? InterlockedCompareExchange(&state_->active_seq, 0, 0) : 0;
    }
    std::uint64_t composition_generation() const {
        return state_ ? CompositionGeneration(ReadCompositionState(*state_)) : 0;
    }
    LONG foreground_pid() const {
        return state_ ? InterlockedCompareExchange(&state_->foreground_pid, 0, 0) : 0;
    }
    LONG service_hook_result() const {
        return state_ ? InterlockedCompareExchange(&state_->service_hook_result, 0, 0) : -1;
    }
    std::string raw_keys() const {
        core::IpcReadStatus status;
        return raw_keys(status);
    }
    std::string raw_keys(core::IpcReadStatus& status, unsigned* attempts = nullptr,
                         LONG* version = nullptr) const {
        if (IsCurrent()) {
            auto text = state_->raw_keys.Read(status, attempts, version);
            if (IsCurrent()) {
                return text;
            }
        }
        status = core::IpcReadStatus::BusyExhausted;
        return {};
    }

    RawReadResult ReadRawSnapshot() const {
        RawReadResult result;
        for (unsigned attempt = 0; attempt < 2 && IsCurrent(); ++attempt) {
            const LONG foreground = ReadLong(state_->foreground_version);
            result.seq = ReadLong(state_->raw_seq);
            result.generation = composition_generation();
            result.text = raw_keys(result.status, &result.attempts, &result.version);
            result.coherent = !(foreground & 1) &&
                              foreground == ReadLong(state_->foreground_version) &&
                              result.status != core::IpcReadStatus::BusyExhausted && IsCurrent();
            if (result.coherent || result.status == core::IpcReadStatus::BusyExhausted) {
                break;
            }
        }
        return result;
    }

    core::CompositionContext ReadCompositionContext() const {
        if (!IsCurrent()) {
            return {};
        }
        for (int attempt = 0; attempt < 4; ++attempt) {
            const LONG version = InterlockedCompareExchange(&state_->foreground_version, 0, 0);
            if ((version & 1) != 0) {
                continue;
            }
            const core::CompositionContext context{
                static_cast<DWORD>(foreground_pid()),
                static_cast<DWORD>(InterlockedCompareExchange(&state_->foreground_tid, 0, 0)),
                static_cast<std::uint64_t>(
                    InterlockedCompareExchange64(&state_->foreground_hwnd, 0, 0)),
                composition_generation(),
                InterlockedCompareExchange(&state_->raw_keys.length, 0, 0) > 0,
            };
            if (version == ReadLong(state_->foreground_version) && IsCurrent()) {
                return context;
            }
        }
        return {};
    }

    void SetCompositionActive(bool active, std::uint64_t generation) {
        if (IsCurrent() && generation != 0) {
            const LONG64 bits = static_cast<LONG64>(generation << 1);
            InterlockedCompareExchange64(&state_->composition_state, bits | (active ? 1 : 0),
                                         bits | (active ? 0 : 1));
        }
    }
    ResetIpcResult RequestExternalReset(DWORD pid, std::uint64_t hwnd, std::uint64_t generation) {
        LastErrorGuard guard;
        ResetIpcResult result;
        if (!CanPushReset()) {
            result.error = result_.error ? result_.error : ERROR_INVALID_HANDLE;
            return result;
        }
        const auto start = IpcClockNow();
        result.wait = WaitForSingleObject(reset_mutex_, 10);
        if (result.wait == WAIT_FAILED) {
            result.error = GetLastError();
        }
        result.waited_ticks = IpcClockNow() - start;
        if (result.wait != WAIT_OBJECT_0 && result.wait != WAIT_ABANDONED) {
            return result;
        }
        if (IsCurrent()) {
            auto& queue = state_->external_resets;
            result.count_before = queue.count;
            result.head_before = queue.head;
            if (result.wait == WAIT_ABANDONED) {
                core::ResetQueueSanitizeAfterAbandon(queue);
            }
            result.count_after = queue.count;
            result.head_after = queue.head;
            core::ResetQueuePush(queue, pid, hwnd, generation, &result.push);
        } else {
            result.error = ERROR_REVISION_MISMATCH;
        }
        ReleaseMutex(reset_mutex_);
        return result;
    }
    bool SetCacheReady(std::string_view code, LONG sequence) {
        return WriteServiceState([&] {
            state_->cache_code.Write(code);
            InterlockedExchange(&state_->cache_ready_seq, sequence);
        });
    }
    bool SetCandidateReady(std::string_view code, LONG sequence) {
        return WriteServiceState([&] {
            state_->candidate_ready_code.Write(code);
            InterlockedExchange(&state_->candidate_ready_seq, sequence);
        });
    }
    void SetServiceHookResult(LONG value) {
        WriteServiceState([&] { InterlockedExchange(&state_->service_hook_result, value); });
    }
    void PublishResolvedProfile(const target::ResolvedProfileSnapshot& snap) {
        WriteServiceState([&] { state_->resolved_profile.Write(snap); });
    }
    void MarkServiceLocalEntry() {
        if (IsCurrent()) {
            InterlockedIncrement64(&state_->service_local_entries);
        }
    }
    void MarkServiceCall() {
        if (IsCurrent()) {
            InterlockedIncrement(&state_->service_calls);
            InterlockedExchange(&state_->last_call_ms, static_cast<LONG>(GetTickCount()));
        }
    }
    void MarkServiceInsert(LONG count) {
        if (IsCurrent()) {
            InterlockedAdd(&state_->service_inserts, count);
            InterlockedExchange(&state_->last_insert_ms, static_cast<LONG>(GetTickCount()));
        }
    }

private:
    template <typename Update>
    bool WriteServiceState(Update&& update) {
        LastErrorGuard guard;
        if (!service_mutex_ || !IsCurrent()) {
            return false;
        }
        const DWORD wait = WaitForSingleObject(service_mutex_, 0);
        if (wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED) {
            return false;
        }
        const bool current = IsCurrent();
        if (current) {
            if (wait == WAIT_ABANDONED) {
                RepairServiceText(state_->cache_code, state_->cache_ready_seq);
                RepairServiceText(state_->candidate_ready_code, state_->candidate_ready_seq);
                if (ReadLong(state_->resolved_profile.version) & 1) {
                    InterlockedExchange(&state_->resolved_profile.verified, 0);
                    InterlockedIncrement(&state_->resolved_profile.version);
                }
            }
            update();
        }
        ReleaseMutex(service_mutex_);
        return current;
    }

    template <std::size_t Capacity>
    static void RepairServiceText(SeqlockText<Capacity>& text, volatile LONG& ready) {
        if (ReadLong(text.version) & 1) {
            InterlockedExchange(&text.length, 0);
            InterlockedExchange(&ready, 0);
            InterlockedIncrement(&text.version);
        }
    }

    ControlBlock* state_ = nullptr;
    HANDLE reset_mutex_ = nullptr;
    HANDLE service_mutex_ = nullptr;
    IpcViewResult result_{};
    std::uint64_t session_ = 0;
    mutable bool diag_flushed_ = false;
};

class ControlIpcSecurity {
public:
    ControlIpcSecurity() {
        HANDLE token = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
            return;
        }
        DWORD size = 0;
        GetTokenInformation(token, TokenUser, nullptr, 0, &size);
        std::vector<unsigned char> user(size);
        const BOOL ok = size && GetTokenInformation(token, TokenUser, user.data(), size, &size);
        CloseHandle(token);
        LPWSTR sid = nullptr;
        if (!ok ||
            !ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid, &sid)) {
            return;
        }
        SetDescriptor(mutex_, sid, L"0x00100001");    // SYNCHRONIZE | MUTEX_MODIFY_STATE
        SetDescriptor(mapping_, sid, L"0x00000006");  // SECTION_MAP_READ | SECTION_MAP_WRITE
        LocalFree(sid);
    }

    ~ControlIpcSecurity() {
        LocalFree(mutex_.lpSecurityDescriptor);
        LocalFree(mapping_.lpSecurityDescriptor);
    }

    ControlIpcSecurity(const ControlIpcSecurity&) = delete;
    ControlIpcSecurity& operator=(const ControlIpcSecurity&) = delete;

    SECURITY_ATTRIBUTES* mutex() { return mutex_.lpSecurityDescriptor ? &mutex_ : nullptr; }
    SECURITY_ATTRIBUTES* mapping() { return mapping_.lpSecurityDescriptor ? &mapping_ : nullptr; }

private:
    static void SetDescriptor(SECURITY_ATTRIBUTES& attrs, const wchar_t* sid,
                              const wchar_t* rights) {
        const auto sddl = std::wstring(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;") + rights + L";;;" + sid +
                          L")S:(ML;;NW;;;ME)";
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1,
                                                                 &descriptor, nullptr)) {
            attrs.lpSecurityDescriptor = descriptor;
        }
    }

    SECURITY_ATTRIBUTES mutex_{sizeof(SECURITY_ATTRIBUTES), nullptr, FALSE};
    SECURITY_ATTRIBUTES mapping_{sizeof(SECURITY_ATTRIBUTES), nullptr, FALSE};
};

// Owner view held exclusively by the Loader process.
class ControlOwner {
public:
    bool Start(std::wstring_view data_dir, DWORD& error_out) {
        error_out = ERROR_SUCCESS;
        ControlIpcSecurity security;
        security_mask_ = (security.mutex() ? core::IpcSecurityMask::kMutex : 0u) |
                         (security.mapping() ? core::IpcSecurityMask::kMapping : 0u);
        owner_ = CreateMutexW(security.mutex(), FALSE, kLoaderMutex);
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
        reset_mutex_ = CreateMutexW(security.mutex(), FALSE, kResetQueueMutex);
        if (!reset_mutex_) {
            error_out = GetLastError();
            return false;
        }
        service_mutex_ = CreateMutexW(security.mutex(), FALSE, kServiceStateMutex);
        if (!service_mutex_) {
            error_out = GetLastError();
            return false;
        }
        mapping_ = CreateFileMappingW(INVALID_HANDLE_VALUE, security.mapping(), PAGE_READWRITE, 0,
                                      sizeof(ControlBlock), kControlMapping);
        if (!mapping_) {
            error_out = GetLastError();
            return false;
        }
        reused_mapping_ = GetLastError() == ERROR_ALREADY_EXISTS;
        state_ = static_cast<ControlBlock*>(
            MapViewOfFile(mapping_, FILE_MAP_WRITE, 0, 0, sizeof(ControlBlock)));
        if (!state_) {
            error_out = GetLastError();
            return false;
        }
        InterlockedExchange(&state_->protocol_version, 0);
        MemoryBarrier();
        const DWORD reset_wait = WaitForSingleObject(reset_mutex_, 2000);
        if (reset_wait != WAIT_OBJECT_0 && reset_wait != WAIT_ABANDONED) {
            error_out = reset_wait == WAIT_FAILED ? GetLastError() : ERROR_TIMEOUT;
            return false;
        }
        const DWORD service_wait = WaitForSingleObject(service_mutex_, 2000);
        if (service_wait != WAIT_OBJECT_0 && service_wait != WAIT_ABANDONED) {
            error_out = service_wait == WAIT_FAILED ? GetLastError() : ERROR_TIMEOUT;
            ReleaseMutex(reset_mutex_);
            return false;
        }
        // A surviving writer may still own a transport slot. Reset the business
        // data, leaving transport ownership untouched until that writer publishes.
        auto* bytes = reinterpret_cast<unsigned char*>(state_);
        constexpr auto first_field = offsetof(ControlBlock, insert_enabled);
        std::memset(bytes + first_field, 0, offsetof(ControlBlock, diag_pool) - first_field);
        if (!reused_mapping_) {
            state_->diag_pool = {};
        }
        drop_baseline_normal_ = state_->diag_pool.normal.Drops();
        drop_baseline_priority_ = state_->diag_pool.priority.Drops();
        core::ResetQueueInit(state_->external_resets);
        LARGE_INTEGER origin{}, frequency{};
        QueryPerformanceCounter(&origin);
        QueryPerformanceFrequency(&frequency);
        FILETIME ft{};
        GetSystemTimeAsFileTime(&ft);
        const auto wall = (static_cast<std::uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
        session_ = (wall ^ (static_cast<std::uint64_t>(origin.QuadPart) << 17) ^
                    (static_cast<std::uint64_t>(GetCurrentProcessId()) << 32)) |
                   1;
        unix_origin_us_ = static_cast<std::int64_t>(wall / 10) - 11644473600000000LL;
        InterlockedExchange(&state_->magic, kControlMagic);
        InterlockedExchange(&state_->mapping_size, sizeof(ControlBlock));
        InterlockedExchange(&state_->header_size_and_schema,
                            (offsetof(ControlBlock, ll_enters) << 16) | core::kDiagSchema);
        InterlockedExchange64(&state_->session_id, static_cast<LONG64>(session_));
        InterlockedExchange64(&state_->qpc_origin, origin.QuadPart);
        InterlockedExchange64(&state_->qpc_frequency, frequency.QuadPart);
        InterlockedExchange(&state_->insert_enabled, 1);
        InterlockedExchange(&state_->alias_enabled, 1);
        InterlockedExchange(&state_->diag_external_enabled, 1);
        state_->data_dir = {};
        state_->data_dir.Write(data_dir);
        InterlockedExchange(&state_->protocol_version, kProtocolVersion);
        ReleaseMutex(service_mutex_);
        ReleaseMutex(reset_mutex_);
        return true;
    }

    ~ControlOwner() {
        if (state_) {
            InterlockedExchange(&state_->protocol_version, 0);
            UnmapViewOfFile(state_);
        }
        if (mapping_) {
            CloseHandle(mapping_);
        }
        if (reset_mutex_) {
            CloseHandle(reset_mutex_);
        }
        if (service_mutex_) {
            CloseHandle(service_mutex_);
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
    bool reused_mapping() const { return reused_mapping_; }
    unsigned security_mask() const { return security_mask_; }
    ControlBlock* state() const { return state_; }
    std::uint64_t session_id() const noexcept { return session_; }
    std::int64_t unix_origin_us() const noexcept { return unix_origin_us_; }
    std::uint64_t qpc_frequency() const noexcept {
        return state_ ? static_cast<std::uint64_t>(ReadLong64(state_->qpc_frequency)) : 0;
    }
    bool TryEmitDiag(const core::DiagEvent& event) const noexcept {
        return ipc::TryEmitDiag(state_, event, session_);
    }
    std::uint64_t DiagDrops() const noexcept {
        const auto normal = state_->diag_pool.normal.Drops() - drop_baseline_normal_;
        const auto priority = state_->diag_pool.priority.Drops() - drop_baseline_priority_;
        return static_cast<std::uint64_t>(normal) + priority;
    }
    bool TraceEnabled() const noexcept {
        return (ReadLong(state_->diag_config_epoch) & kTraceEnabledEpochBit) != 0;
    }
    bool SetTraceEnabled(bool enabled) noexcept {
        // Collector is the only writer. The epoch's low bit is the effective
        // setting so producers read the flag and its epoch in one operation.
        if (TraceEnabled() == enabled) {
            return false;
        }
        InterlockedExchange(&state_->diag_trace_enabled, enabled);
        InterlockedIncrement(&state_->diag_config_epoch);
        return true;
    }
    void StopExternalDiagnostics() noexcept {
        InterlockedExchange(&state_->diag_external_enabled, 0);
    }
    std::uint64_t MarkLlEnter() noexcept { return InterlockedIncrement64(&state_->ll_enters); }
    void MarkLlExit() noexcept { InterlockedIncrement64(&state_->ll_exits); }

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
    LONG PublishRawKeys(std::string_view keys, std::uint64_t generation, DWORD pid, DWORD tid,
                        std::uint64_t hwnd) {
        if (!state_) {
            return 0;
        }
        InterlockedIncrement(&state_->foreground_version);
        if (CompositionGeneration(ReadCompositionState(*state_)) != generation) {
            InterlockedExchange64(&state_->composition_state, static_cast<LONG64>(generation << 1));
        }
        InterlockedExchange(&state_->foreground_pid, static_cast<LONG>(pid));
        InterlockedExchange(&state_->foreground_tid, static_cast<LONG>(tid));
        InterlockedExchange64(&state_->foreground_hwnd, static_cast<LONG64>(hwnd));
        state_->raw_keys.Write(keys);
        const LONG seq = InterlockedIncrement(&state_->raw_seq);
        InterlockedExchange(&state_->active_seq, seq);
        InterlockedIncrement(&state_->foreground_version);
        InterlockedIncrement64(&state_->raw_publishes);
        if (!keys.empty()) {
            InterlockedIncrement64(&state_->non_empty_raw_publishes);
        }
        return seq;
    }

    bool ReadFlags(bool& single_char, bool& disabled) const {
        if (!state_) {
            return false;
        }
        single_char = InterlockedCompareExchange(&state_->single_char, 0, 0) != 0;
        disabled = InterlockedCompareExchange(&state_->insert_enabled, 0, 0) == 0;
        return true;
    }

    bool CompositionActive() const { return state_ && (ReadCompositionState(*state_) & 1) != 0; }
    core::FixedResetBatch DrainExternalResets(std::int32_t& cursor_seq,
                                              ResetIpcResult& status) const {
        LastErrorGuard guard;
        if (!state_ || !reset_mutex_) {
            return {};
        }
        // Leave a busy queue for the next key without waiting in the LL hook.
        const auto start = IpcClockNow();
        status.wait = WaitForSingleObject(reset_mutex_, 0);
        if (status.wait == WAIT_FAILED) {
            status.error = GetLastError();
        }
        status.waited_ticks = IpcClockNow() - start;
        if (status.wait != WAIT_OBJECT_0 && status.wait != WAIT_ABANDONED) {
            return {};
        }
        auto& queue = state_->external_resets;
        status.count_before = queue.count;
        status.head_before = queue.head;
        if (status.wait == WAIT_ABANDONED) {
            core::ResetQueueSanitizeAfterAbandon(queue);
        }
        status.count_after = queue.count;
        status.head_after = queue.head;
        auto events = core::ResetQueueDrainFixed(queue, cursor_seq);
        ReleaseMutex(reset_mutex_);
        return events;
    }
    LONG RawSeq() const { return state_ ? InterlockedCompareExchange(&state_->raw_seq, 0, 0) : 0; }
    LONG CacheReadySeq() const {
        return state_ ? InterlockedCompareExchange(&state_->cache_ready_seq, 0, 0) : 0;
    }
    std::string CacheCode() const { return state_ ? state_->cache_code.Read() : std::string(); }
    LONG CandidateReadySeq() const {
        return state_ ? InterlockedCompareExchange(&state_->candidate_ready_seq, 0, 0) : 0;
    }
    std::string CandidateReadyCode(core::IpcReadStatus& status, unsigned* attempts,
                                   LONG* version) const {
        if (state_) {
            return state_->candidate_ready_code.Read(status, attempts, version);
        }
        status = core::IpcReadStatus::BusyExhausted;
        return {};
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
    HANDLE service_mutex_ = nullptr;
    HANDLE mapping_ = nullptr;
    ControlBlock* state_ = nullptr;
    bool owns_mutex_ = false;
    bool reused_mapping_ = false;
    unsigned security_mask_ = 0;
    std::uint64_t session_ = 0;
    std::int64_t unix_origin_us_ = 0;
    std::uint32_t drop_baseline_normal_ = 0;
    std::uint32_t drop_baseline_priority_ = 0;
};

}  // namespace doubao_table::ipc
#endif
