#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "service/service_hook.h"

#ifdef _WIN64

#include "common/log.h"
#include "common/utf8.h"
#include "common/win_util.h"
#include "core/aux_table.h"
#include "core/code_table.h"
#include "core/pipeline.h"
#include "core/scheme.h"
#include "core/unified_index.h"
#include "ipc/control_block.h"
#include "target/doubao_profile.h"
#include "target/patch_verify.h"
#include "target/trampoline.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <string>
#include <vector>

namespace doubao_table::service {
namespace {

using core::DiagEventId;
using core::DiagLevel;
using core::SkipReason;
using core::IpcReadStatus;
using common::DiagCode;
constexpr auto kFlight = core::kDiagFlagFlightOnly;

void Emit(const ipc::ControlView& view, DiagEventId event, DiagLevel level,
          common::DiagFields fields = {}, std::uint16_t flags = 0) {
    common::EmitDiagEvent(view, core::DiagRole::Service, event, level, fields, flags);
}

std::uint64_t ServiceCreationTime() {
    static const auto time = common::ProcessCreationTime();
    return time;
}

alignas(8) volatile LONG64 g_callback_entries = 0;
volatile LONG g_skipped_entries = 0;

target::DoubaoProfile g_profile{};
target::NativeFunctions g_native{};
std::mutex g_install_mutex;
const unsigned char* g_installed_site = nullptr;
const unsigned char* g_installed_relay = nullptr;

std::mutex g_dict_mutex;
core::Scheme g_scheme = core::DefaultJdeScheme();
core::CodeTable g_table;
core::AuxTable g_aux;
core::UnifiedIndex g_unified;
bool g_unified_checked = false;

std::filesystem::path g_table_path;
std::filesystem::path g_aux_path;
std::filesystem::path g_unified_path;
std::filesystem::path g_scheme_path;


std::mutex g_native_cache_mutex;
std::string g_native_cache_code;
std::vector<std::string> g_native_cache_words;
// Serializes SeqlockText writes from ImeService in case multiple engine threads
// invoke candidate callbacks concurrently (enforces single-writer invariant).
std::mutex g_ipc_write_mutex;

thread_local bool tl_in_prepend = false;
thread_local void* tl_last_result = nullptr;
thread_local std::string tl_last_code;
thread_local std::size_t tl_last_insert_index = 0;
thread_local void* tl_last_first_candidate = nullptr;

std::string NormalizeNativeCode(const target::NativeString<char>& raw) {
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

struct DictionaryState {
    unsigned loaded;
    std::size_t main_items;
    std::size_t aux_items;
    std::size_t index_items;
};

DictionaryState ReadDictionaries() {
    return {(g_table.loaded() ? 1u : 0u) | (g_aux.loaded() ? 2u : 0u) |
            (g_unified.loaded() ? 4u : 0u), g_table.size(), g_aux.size(), g_unified.size()};
}

void ReportDictionaries(const ipc::ControlView& view, DictionaryState state,
                        std::uint64_t start, unsigned changes) {
    Emit(view, DiagEventId::DictionaryState, (state.loaded & 1) ? DiagLevel::Info : DiagLevel::Warn,
         {!!(state.loaded & 1), state.main_items, !!(state.loaded & 2), state.aux_items,
          !!(state.loaded & 4), state.index_items,
          common::QpcElapsedUs(start, common::QueryQpcNow(), view.qpc_frequency()), changes});
}

void EnsureDictionariesLoaded(const ipc::ControlView& view) {
    const auto start = common::QueryQpcNow();
    const auto old = ReadDictionaries();
    const bool table_ok = g_table.ReloadIfChanged(g_table_path);
    const bool aux_ok = g_aux.ReloadIfChanged(g_aux_path);
    unsigned changes = 0;
    if (!g_unified_checked) {
        g_unified_checked = true;
        std::error_code error;
        if (!g_unified_path.empty() && std::filesystem::exists(g_unified_path, error)) {
            changes |= g_unified.Load(g_unified_path) ? 1u : 2u;
        } else {
            changes |= error ? 2u : 4u;
        }
    }
    const auto now = ReadDictionaries();
    if (old.main_items != now.main_items || old.loaded != now.loaded) changes |= 8;
    if (old.aux_items != now.aux_items) changes |= 16;
    const unsigned failures = (!table_ok ? 1u : 0u) | (!aux_ok ? 2u : 0u);
    static unsigned previous_failures = 0;
    if (failures != previous_failures) {
        changes |= (failures << 5) | 128;
        previous_failures = failures;
    }
    if (changes) ReportDictionaries(view, now, start, changes);
}

void PrependCodeTable(const unsigned char* engine, void* result, std::uint64_t callback_id,
                      unsigned strategy) {
    ipc::ControlView control(ipc::ControlViewAccess::Service);
    common::ObserveDiagView(control, core::DiagRole::Service);
    const bool ipc_ready = static_cast<bool>(control);
    if (ipc_ready) {
        control.MarkServiceLocalEntry();
        control.MarkServiceCall();
    }
    auto raw_seq = control.raw_seq();
    auto generation = control.composition_generation();
    const auto session = control.session_id();
    thread_local std::uint64_t last_session = core::kDiagNa;
    thread_local LONG last_raw = -1;
    thread_local std::uint64_t last_generation = 0;
    thread_local unsigned reasons = 0;
    const bool new_raw = session != last_session || raw_seq != last_raw ||
                         generation != last_generation;
    if (new_raw) {
        last_session = session;
        last_raw = raw_seq;
        last_generation = generation;
        reasons = 0;
    }
    if (new_raw || control.trace_enabled()) {
        Emit(control, DiagEventId::CandidateCallback,
             ipc_ready ? (new_raw ? DiagLevel::Info : DiagLevel::Trace) : DiagLevel::Warn,
             {callback_id, strategy, 0, 1, ipc_ready, DiagCode(raw_seq), generation,
              ServiceCreationTime()}, kFlight);
    }
    const auto skip = [&](SkipReason reason, std::size_t length = 0,
                          std::uint64_t read = core::kDiagNotRun) {
        const auto bit = 1u << static_cast<unsigned>(reason);
        const bool first = !(reasons & bit);
        reasons |= bit;
        if (!first && !control.trace_enabled()) return;
        const auto& status = control.view_result();
        const bool abnormal = reason == SkipReason::NoControl || reason == SkipReason::Unverified ||
                              reason == SkipReason::SeqlockBusy;
        Emit(control, DiagEventId::CandidateSkip,
             first ? (abnormal ? DiagLevel::Warn : DiagLevel::Info) : DiagLevel::Trace,
             {DiagCode(reason), callback_id, DiagCode(status.stage), status.error,
              ipc_ready ? DiagCode(raw_seq) : core::kDiagNa, generation, length, read},
             abnormal ? 0 : kFlight);
    };
    if (!ipc_ready) {
        skip(SkipReason::NoControl);
        return;
    }
    if (!control.insert_enabled()) {
        skip(SkipReason::InsertDisabled);
        return;
    }
    if (!g_profile.verified) {
        skip(SkipReason::Unverified);
        return;
    }

    auto snapshot = control.ReadRawSnapshot();
    raw_seq = snapshot.seq;
    generation = snapshot.generation;
    const auto read_status = snapshot.status;
    std::string code = std::move(snapshot.text);
    thread_local IpcReadStatus previous_status = IpcReadStatus::Ok;
    const bool bad_read = read_status == IpcReadStatus::BusyExhausted ||
                          read_status == IpcReadStatus::InvalidLength;
    if ((read_status != previous_status && (bad_read || previous_status >= IpcReadStatus::BusyExhausted)) ||
        control.trace_enabled()) {
        Emit(control, DiagEventId::IpcReadResult,
             read_status == previous_status ? DiagLevel::Trace :
             (bad_read ? DiagLevel::Warn : DiagLevel::Info),
             {0, DiagCode(read_status), snapshot.attempts, DiagCode(snapshot.version), code.size(),
              DiagCode(raw_seq)});
    }
    previous_status = read_status;
    std::size_t raw_size = 0;
    target::NativeString<char> local_raw;
    const target::NativeString<char>* raw = nullptr;

    if (g_profile.can_call_input_state) {
        raw = g_native.input_state();
        raw_size = raw ? raw->size : 0;
        if (code.empty() && raw) {
            code = NormalizeNativeCode(*raw);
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

    if (code.empty() || !raw) {
        skip(bad_read ? SkipReason::SeqlockBusy :
             (code.empty() ? SkipReason::NoRaw : SkipReason::NoNativeInput),
             code.size(), DiagCode(read_status));
        return;
    }

    struct ReadyGuard {
        ipc::ControlView& ctrl;
        const std::string& key;
        LONG seq;
        std::uint64_t generation;
        std::uint64_t id;
        bool coherent;
        SkipReason reason = SkipReason::None;
        unsigned inserted = 0;
        ~ReadyGuard() {
            {
                std::lock_guard<std::mutex> write_lock(g_ipc_write_mutex);
                if (!ctrl.SetCandidateReady(key, seq)) return;
            }
            Emit(ctrl, DiagEventId::CandidateAck, DiagLevel::Info,
                 {id, DiagCode(seq), generation, DiagCode(reason), inserted, coherent}, kFlight);
        }
    } ready_guard{control, code, raw_seq, generation, callback_id, snapshot.coherent};

    unsigned int page_size = 9;
    if (g_profile.has_page_size_field) {
        std::memcpy(&page_size, engine + g_profile.page_size_offset, sizeof(page_size));
        if (page_size == 0 || page_size > 64) {
            page_size = 9;
        }
    }

    const std::size_t native_count = g_native.candidate_count(result);
    void** native_begin = nullptr;
    if (native_count != 0) {
        native_begin = *reinterpret_cast<void***>(static_cast<unsigned char*>(result) + 8);
    }

    // Cache 4-code native 2-char candidates for 5-code auxiliary filtering.
    std::vector<std::string> cached_native;
    {
        std::lock_guard<std::mutex> dict_lock(g_dict_mutex);
        EnsureDictionariesLoaded(control);
        const core::AliasEngine aliases(g_scheme);

        if (g_scheme.aux_enabled && code.size() == g_scheme.aux_base_len) {
            const std::string native_code = aliases.MapFullCode(code);
            std::vector<std::string> pool;
            if (native_begin) {
                const std::size_t cap = std::min<std::size_t>(native_count, 128);
                pool.reserve(cap);
                for (std::size_t i = 0; i < cap; ++i) {
                    const std::string text = target::CandidateTextUtf8(native_begin[i]);
                    if (common::Utf8CharLength(text) == g_scheme.aux_word_char_len) {
                        pool.push_back(text);
                    }
                }
            }
            const auto pool_count = pool.size();
            {
                std::lock_guard<std::mutex> cache_lock(g_native_cache_mutex);
                g_native_cache_code = native_code;
                g_native_cache_words = std::move(pool);
            }
            LONG cache_seq = 0;
            {
                std::lock_guard<std::mutex> write_lock(g_ipc_write_mutex);
                cache_seq = control.active_seq();
                if (!control.SetCacheReady(native_code, cache_seq)) cache_seq = 0;
            }
            if (cache_seq) {
                Emit(control, DiagEventId::CacheAck, DiagLevel::Info,
                     {callback_id, DiagCode(raw_seq), generation, DiagCode(cache_seq), native_count,
                      pool_count}, kFlight);
            }
        } else if (g_scheme.aux_enabled && code.size() == g_scheme.aux_base_len + 1) {
            const std::string native_base =
                aliases.MapFullCode(std::string_view(code).substr(0, g_scheme.aux_base_len));
            std::lock_guard<std::mutex> cache_lock(g_native_cache_mutex);
            if (g_native_cache_code == native_base) {
                cached_native = g_native_cache_words;
            }
        }
    }

    core::PipelineRequest req;
    req.code = code;
    req.page_size = page_size;
    req.single_char_mode = control.single_char();
    req.native_count = native_count;
    if (native_begin && native_count > 0) {
        req.native_first_text = target::CandidateTextUtf8(native_begin[0]);
    }
    req.cached_native_words = std::move(cached_native);

    core::InsertionPlan plan;
    {
        std::lock_guard<std::mutex> dict_lock(g_dict_mutex);
        core::CandidatePipeline pipeline(g_scheme, g_table, &g_aux, &g_unified);
        plan = pipeline.Evaluate(req);
    }

    if (new_raw || control.trace_enabled()) {
        Emit(control, DiagEventId::PipelineResult, new_raw ? DiagLevel::Info : DiagLevel::Trace,
             {callback_id, DiagCode(raw_seq), generation, plan.items.size(), native_count,
              page_size, plan.aux_mode, plan.insert_index}, kFlight);
    }
    if (plan.items.empty()) {
        ready_guard.reason = SkipReason::NoPlan;
        skip(ready_guard.reason, code.size(), DiagCode(read_status));
        return;
    }

    // Deduplicate against repeated rebuild callbacks on the same result buffer.
    if (tl_last_result == result && tl_last_code == code && tl_last_first_candidate &&
        native_begin && native_count > tl_last_insert_index &&
        native_begin[tl_last_insert_index] == tl_last_first_candidate) {
        ready_guard.reason = SkipReason::Dedup;
        skip(ready_guard.reason, code.size(), DiagCode(read_status));
        Emit(control, DiagEventId::CandidateDedup, new_raw ? DiagLevel::Info : DiagLevel::Trace,
             {callback_id, DiagCode(raw_seq), tl_last_insert_index, 31}, kFlight);
        return;
    }

    struct ReentryGuard {
        bool& flag;
        explicit ReentryGuard(bool& f) : flag(f) { flag = true; }
        ~ReentryGuard() { flag = false; }
    } reentry(tl_in_prepend);

    const std::size_t consumed_len = raw_size != 0 ? raw_size : code.size();
    const auto consumed = static_cast<std::uint16_t>(consumed_len);
    unsigned int insert_pos = static_cast<unsigned int>(plan.insert_index);
    unsigned int inserted = 0;
    unsigned int invalid_utf8 = 0;
    unsigned int build_failed = 0;
    tl_last_first_candidate = nullptr;

    for (const auto& item : plan.items) {
        const std::wstring wide = common::Utf8ToWide(item.text);
        if (wide.empty()) {
            ++invalid_utf8;
            continue;
        }
        target::NativeString<wchar_t> phrase;
        g_native.assign_wide(&phrase, wide.data(), wide.size());
        target::NativeSyllables syllables;
        g_native.build_syllables(&syllables, &consumed, &consumed + 1);
        void* candidate = g_native.make_phrase(&phrase, &syllables, 0, raw);
        if (candidate) {
            g_native.insert_candidate(result, insert_pos++, candidate);
            ++inserted;
            if (!tl_last_first_candidate) {
                tl_last_result = result;
                tl_last_code = code;
                tl_last_insert_index = plan.insert_index;
                tl_last_first_candidate = candidate;
            }
        } else {
            ++build_failed;
        }
    }

    ready_guard.inserted = inserted;
    if (inserted) control.MarkServiceInsert(static_cast<LONG>(inserted));
    thread_local bool previous_insert_failure = false;
    const bool failed = !inserted;
    const bool insert_changed = failed != previous_insert_failure;
    previous_insert_failure = failed;
    Emit(control, DiagEventId::CandidateInsertResult,
         inserted ? DiagLevel::Info : DiagLevel::Warn,
         {callback_id, DiagCode(raw_seq), generation, plan.items.size(), invalid_utf8, build_failed,
          inserted, plan.insert_index}, insert_changed ? 0 : kFlight);
}

void RecordSkippedCallback(std::uint64_t id, unsigned strategy, SkipReason reason) {
    // No additional IPC view for callbacks that previously skipped the pipeline.
    const LONG bit = 1L << static_cast<unsigned>(reason);
    if ((InterlockedOr(&g_skipped_entries, bit) & bit) != 0) return;
    common::BufferDiagEvent(core::DiagRole::Service, DiagEventId::CandidateCallback,
                            DiagLevel::Info, {id, strategy, reason == SkipReason::Reentry,
                                              reason != SkipReason::PagingOtherResult, core::kDiagNa,
                                              core::kDiagNa, core::kDiagNa, ServiceCreationTime()});
    common::BufferDiagEvent(core::DiagRole::Service, DiagEventId::CandidateSkip,
                            DiagLevel::Info, {DiagCode(reason), id});
}

void OnCandidateBuilderDetour(const unsigned char* engine, const unsigned char* /*state*/) {
    const auto id = static_cast<std::uint64_t>(InterlockedIncrement64(&g_callback_entries));
    const auto strategy = static_cast<unsigned>(target::HookStrategy::CandidateBuilderDetour);
    if (tl_in_prepend) {
        RecordSkippedCallback(id, strategy, SkipReason::Reentry);
        return;
    }
    PrependCodeTable(engine,
                     const_cast<unsigned char*>(engine + g_profile.ranked_result_offset), id, strategy);
}

std::size_t OnPagingCountCall(void* result, const unsigned char* engine) {
    const auto id = static_cast<std::uint64_t>(InterlockedIncrement64(&g_callback_entries));
    const auto strategy = static_cast<unsigned>(target::HookStrategy::PagingCountCallPatch);
    if (tl_in_prepend) {
        RecordSkippedCallback(id, strategy, SkipReason::Reentry);
    } else if (result == engine + g_profile.ranked_result_offset) {
        PrependCodeTable(engine, result, id, strategy);
    } else {
        RecordSkippedCallback(id, strategy, SkipReason::PagingOtherResult);
    }
    return g_native.candidate_count(result);
}

DWORD PrepareServiceHook(HMODULE hook_module, const unsigned char* image) {
    ipc::ControlView view(ipc::ControlViewAccess::Service);
    common::ObserveDiagView(view, core::DiagRole::Service);
    const auto start = common::QueryQpcNow();
    const auto report = [&](unsigned stage, DWORD error, unsigned strategy) {
        Emit(view, DiagEventId::ServicePrepare, error ? DiagLevel::Error : DiagLevel::Info,
             {stage, error, strategy, core::kDiagBuild,
              common::QpcElapsedUs(start, common::QueryQpcNow(), view.qpc_frequency()),
              ServiceCreationTime()});
    };
    const std::wstring dir = common::ModuleDirectoryOf(hook_module);
    if (dir.empty()) {
        report(1, ERROR_BAD_PATHNAME, 0);
        return ERROR_BAD_PATHNAME;
    }

    const std::filesystem::path base(dir);
    g_table_path = base / L"code_table.txt";
    g_aux_path = base / L"aux1.tsv";
    g_unified_path = base / L"unified.bin";
    g_scheme_path = base / L"scheme.ini";

    {
        std::lock_guard<std::mutex> lock(g_dict_mutex);
        g_scheme = core::DefaultJdeScheme();
        core::LoadSchemeOverridesFile(g_scheme_path, g_scheme);
        g_aux.Load(g_aux_path);
        g_table.Load(g_table_path);
        ReportDictionaries(view, ReadDictionaries(), start, 0);
    }

    target::DoubaoProfile profile;
    if (!target::DetectProfileFromImage(image, profile)) {
        report(2, ERROR_NOT_SUPPORTED, 0);
        Emit(view, DiagEventId::LayoutVerify, DiagLevel::Error, {0, 0, 0, 0, ERROR_NOT_SUPPORTED});
        if (view) {
            target::ResolvedProfileSnapshot failed{};
            failed.pid = GetCurrentProcessId();
            std::lock_guard<std::mutex> write_lock(g_ipc_write_mutex);
            view.PublishResolvedProfile(failed);
        }
        return ERROR_NOT_SUPPORTED;
    }
    target::LayoutObservation layout;
    const bool verified = target::ResolveAndVerifyLayout(image, profile, &layout);
    const auto strategy = static_cast<unsigned>(profile.strategy);
    Emit(view, DiagEventId::LayoutVerify, verified ? DiagLevel::Info : DiagLevel::Error,
         {layout.stage, verified, strategy, layout.matches,
          DiagCode(verified ? ERROR_SUCCESS : ERROR_NOT_SUPPORTED)});
    if (!verified) {
        report(3, ERROR_NOT_SUPPORTED, strategy);
        if (view) {
            target::ResolvedProfileSnapshot failed{};
            failed.pid = GetCurrentProcessId();
            std::lock_guard<std::mutex> write_lock(g_ipc_write_mutex);
            view.PublishResolvedProfile(failed);
        }
        return ERROR_NOT_SUPPORTED;
    }
    // A callback already in an older relay may still read these during reinstallation.
    g_native = target::BindNativeFunctions(image, profile);
    g_profile = profile;
    report(0, ERROR_SUCCESS, strategy);
    return ERROR_SUCCESS;
}

bool IsInstalledHookIntact(target::PatchObservation& check) {
    if (!g_installed_relay) return false;
    const auto site = reinterpret_cast<std::uintptr_t>(g_installed_site);
    const auto relay = reinterpret_cast<std::uintptr_t>(g_installed_relay);
    const auto read = [&](const void* address, unsigned char* bytes, std::size_t size,
                          std::size_t& received, unsigned stage) {
        check.stage = stage;
        SIZE_T read_bytes = 0;
        const BOOL ok = ReadProcessMemory(GetCurrentProcess(), address, bytes, size, &read_bytes);
        received = read_bytes;
        check.error = ok ? (received == size ? ERROR_SUCCESS : ERROR_PARTIAL_COPY) : GetLastError();
        return !check.error;
    };
    const auto verify_relay = [&](std::uintptr_t target_address) {
        check.stage = 4;
        return target_address == relay;
    };
    std::uintptr_t target_address = 0;
    bool intact = false;
    if (g_profile.strategy == target::HookStrategy::CandidateBuilderDetour) {
        unsigned char patch[5];
        unsigned char prologue[target::kDetourRelayPrologue.size()];
        if (!read(g_installed_site, patch, sizeof(patch), check.site_read, 2)) return false;
        check.stage = 3;
        intact = target::ValidateDetourPatch(patch, sizeof(patch), site, target_address) &&
            verify_relay(target_address) &&
            read(g_installed_relay, prologue, sizeof(prologue), check.relay_read, 5) &&
            target::MatchesDetourRelayPrologue(prologue, sizeof(prologue));
    } else {
        unsigned char patch[8];
        unsigned char prologue[target::kPagingRelayPrologue.size()];
        if (!read(g_installed_site, patch, sizeof(patch), check.site_read, 2)) return false;
        check.stage = 3;
        intact = target::ValidatePagingCallBlockPatch(
            patch, site, g_profile.count_call_offset,
            reinterpret_cast<std::uintptr_t>(g_native.candidate_count), target_address) &&
            verify_relay(target_address) &&
            read(g_installed_relay, prologue, sizeof(prologue), check.relay_read, 5) &&
            target::MatchesPagingRelayPrologue(prologue);
    }
    if (intact) check.stage = 6;
    return intact;
}

DWORD InitializeServiceHook(HMODULE hook_module) {
    auto* image = reinterpret_cast<unsigned char*>(GetModuleHandleW(nullptr));
    if (!g_profile.verified) {
        const DWORD status = PrepareServiceHook(hook_module, image);
        if (status != ERROR_SUCCESS) {
            return status;
        }
    }

    auto* site = image + g_profile.hook_site_rva;
    DWORD status = ERROR_NOT_SUPPORTED;
    target::PatchInstallStage stage{};
    const auto start = common::QueryQpcNow();
    if (g_profile.strategy == target::HookStrategy::CandidateBuilderDetour) {
        status = target::InstallDetour5(hook_module, site, g_profile.detour_expected_bytes,
                                        &OnCandidateBuilderDetour, g_installed_relay, &stage);
    } else if (g_profile.strategy == target::HookStrategy::PagingCountCallPatch) {
        status = target::InstallPagingCallPatch(hook_module, site, g_profile.count_call_offset,
                                                image + g_profile.candidate_count_rva,
                                                &OnPagingCountCall, g_installed_relay, &stage);
    }
    if (status == ERROR_SUCCESS) {
        g_installed_site = site;
    }

    {
        ipc::ControlView view(ipc::ControlViewAccess::Service);
        common::ObserveDiagView(view, core::DiagRole::Service);
        Emit(view, DiagEventId::ServiceInstallResult, status ? DiagLevel::Error : DiagLevel::Info,
             {DiagCode(g_profile.strategy), status,
              g_profile.strategy == target::HookStrategy::CandidateBuilderDetour ? 5u : 8u,
              common::QpcElapsedUs(start, common::QueryQpcNow(), view.qpc_frequency()),
              g_installed_relay != nullptr, DiagCode(stage)});
        if (view) {
            target::ResolvedProfileSnapshot snap;
            // Preserve the verified layout for Loader even if a repair fails.
            snap.verified = g_installed_relay != nullptr;
            snap.pid = GetCurrentProcessId();
            snap.strategy = static_cast<std::int32_t>(g_profile.strategy);
            snap.native_selection = g_profile.native_selection;
            snap.count_call_offset = g_profile.count_call_offset;
            snap.hook_site_rva = g_profile.hook_site_rva;
            snap.candidate_count_rva = g_profile.candidate_count_rva;
            std::lock_guard<std::mutex> write_lock(g_ipc_write_mutex);
            view.PublishResolvedProfile(snap);
        }
    }
    return status;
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
    ipc::ControlView view(ipc::ControlViewAccess::Service);
    common::ObserveDiagView(view, core::DiagRole::Service);
    const auto publish = [&](DWORD value) {
        view.SetServiceHookResult(static_cast<LONG>(value));
        return value;
    };
    if (!IsImeServiceProcess()) return publish(ERROR_NOT_SUPPORTED);
    std::lock_guard<std::mutex> lock(g_install_mutex);
    target::PatchObservation check;
    const bool intact = IsInstalledHookIntact(check);
    static int previous = -1;
    const auto outcome = intact ? 1 : (g_installed_relay ? 2 : 0);
    if (previous != outcome || view.trace_enabled()) {
        Emit(view, DiagEventId::ServiceIntegrity,
             previous == outcome ? DiagLevel::Trace : (outcome == 2 ? DiagLevel::Warn : DiagLevel::Info),
             {DiagCode(g_profile.strategy), intact,
              g_profile.strategy == target::HookStrategy::CandidateBuilderDetour ? 5u : 8u,
              check.stage, check.error, check.site_read, 0, check.relay_read});
        previous = outcome;
    }
    if (intact) return publish(ERROR_SUCCESS);
    return publish(InitializeServiceHook(hook_module));
}

}  // namespace doubao_table::service

#endif
