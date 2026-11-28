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
common::FileLogger g_logger;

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

void EnsureDictionariesLoaded() {
    g_table.ReloadIfChanged(g_table_path);
    g_aux.ReloadIfChanged(g_aux_path);
    if (!g_unified_checked) {
        g_unified_checked = true;
        if (!g_unified_path.empty() && std::filesystem::exists(g_unified_path)) {
            if (!g_unified.Load(g_unified_path)) {
                g_logger.Log("service", "failed to load optional unified index");
            }
        }
    }
}

void PrependCodeTable(const unsigned char* engine, void* result) {
    ipc::ControlView control;
    if (!control || !control.insert_enabled()) {
        g_logger.Log("service", "skip control=%d insert=%d", control ? 1 : 0,
                     control ? static_cast<int>(control.insert_enabled()) : -1);
        return;
    }
    if (!g_profile.verified) {
        g_logger.Log("service", "skip unverified layout");
        return;
    }

    std::string code = control.raw_keys();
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
        g_logger.Log("service", "skip no_raw fgpid=%ld", control.foreground_pid());
        return;
    }

    struct ReadyGuard {
        ipc::ControlView& ctrl;
        std::string key;
        LONG seq;
        ~ReadyGuard() {
            std::lock_guard<std::mutex> write_lock(g_ipc_write_mutex);
            ctrl.SetCandidateReady(key, seq);
        }
    } ready_guard{control, code, control.raw_seq()};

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
        EnsureDictionariesLoaded();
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
            {
                std::lock_guard<std::mutex> cache_lock(g_native_cache_mutex);
                g_native_cache_code = native_code;
                g_native_cache_words = std::move(pool);
            }
            {
                std::lock_guard<std::mutex> write_lock(g_ipc_write_mutex);
                control.SetCacheReady(native_code, control.active_seq());
            }
            g_logger.Log("service", "cached native 4-code=%s mapped=%s native=%zu",
                         code.c_str(), native_code.c_str(), native_count);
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

    if (plan.items.empty()) {
        g_logger.Log("service", "skip no_match code=%s native=%zu", code.c_str(), native_count);
        return;
    }

    // Deduplicate against repeated rebuild callbacks on the same result buffer.
    if (tl_last_result == result && tl_last_code == code && tl_last_first_candidate &&
        native_begin && native_count > tl_last_insert_index &&
        native_begin[tl_last_insert_index] == tl_last_first_candidate) {
        g_logger.Log("service", "skip dedup code=%s index=%zu", code.c_str(), tl_last_insert_index);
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
    tl_last_first_candidate = nullptr;

    for (const auto& item : plan.items) {
        const std::wstring wide = common::Utf8ToWide(item.text);
        if (wide.empty()) {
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
        }
    }

    if (inserted != 0) {
        control.MarkServiceInsert(static_cast<LONG>(inserted));
        g_logger.Log("service", "inserted code=%s count=%u at=%zu aux=%d total=%zu",
                     code.c_str(), inserted, plan.insert_index, plan.aux_mode ? 1 : 0,
                     g_native.candidate_count(result));
    }
}

void OnCandidateBuilderDetour(const unsigned char* engine, const unsigned char* /*state*/) {
    if (tl_in_prepend) {
        return;
    }
    {
        ipc::ControlView counter;
        counter.MarkServiceCall();
    }
    PrependCodeTable(engine,
                     const_cast<unsigned char*>(engine + g_profile.ranked_result_offset));
}

std::size_t OnPagingCountCall(void* result, const unsigned char* engine) {
    if (tl_in_prepend) {
        return g_native.candidate_count(result);
    }
    if (result == engine + g_profile.ranked_result_offset) {
        {
            ipc::ControlView counter;
            counter.MarkServiceCall();
        }
        PrependCodeTable(engine, result);
    }
    return g_native.candidate_count(result);
}

DWORD PrepareServiceHook(HMODULE hook_module, const unsigned char* image) {
    const std::wstring dir = common::ModuleDirectoryOf(hook_module);
    if (dir.empty()) {
        return ERROR_BAD_PATHNAME;
    }
    g_logger.Configure(dir, L"doubao-table-diag.log", true);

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
    }

    target::DoubaoProfile profile;
    if (!target::DetectProfileFromImage(image, profile)) {
        g_logger.Log("service", "unsupported ImeService PE image");
        ipc::ControlView view;
        if (view) {
            target::ResolvedProfileSnapshot failed{};
            failed.pid = GetCurrentProcessId();
            std::lock_guard<std::mutex> write_lock(g_ipc_write_mutex);
            view.PublishResolvedProfile(failed);
        }
        return ERROR_NOT_SUPPORTED;
    }
    if (!target::ResolveAndVerifyLayout(image, profile)) {
        g_logger.Log("service", "interface contract verification failed for %s",
                     profile.version_name);
        ipc::ControlView view;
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
    return ERROR_SUCCESS;
}

bool IsInstalledHookIntact() {
    if (!g_installed_relay) {
        return false;
    }
    const auto site = reinterpret_cast<std::uintptr_t>(g_installed_site);
    const auto relay = reinterpret_cast<std::uintptr_t>(g_installed_relay);
    HANDLE process = GetCurrentProcess();
    std::uintptr_t target_address = 0;
    if (g_profile.strategy == target::HookStrategy::CandidateBuilderDetour) {
        unsigned char patch[5];
        unsigned char prologue[target::kDetourRelayPrologue.size()];
        return ReadProcessMemory(process, g_installed_site, patch, sizeof(patch), nullptr) &&
               target::ValidateDetourPatch(patch, sizeof(patch), site, target_address) &&
               target_address == relay &&
               ReadProcessMemory(process, g_installed_relay, prologue, sizeof(prologue), nullptr) &&
               target::MatchesDetourRelayPrologue(prologue, sizeof(prologue));
    }
    const auto original_target = reinterpret_cast<std::uintptr_t>(g_native.candidate_count);
    unsigned char patch[8];
    unsigned char prologue[target::kPagingRelayPrologue.size()];
    return ReadProcessMemory(process, g_installed_site, patch, sizeof(patch), nullptr) &&
           target::ValidatePagingCallBlockPatch(patch, site, g_profile.count_call_offset,
                                                original_target, target_address) &&
           target_address == relay &&
           ReadProcessMemory(process, g_installed_relay, prologue, sizeof(prologue), nullptr) &&
           target::MatchesPagingRelayPrologue(prologue);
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
    if (g_profile.strategy == target::HookStrategy::CandidateBuilderDetour) {
        status = target::InstallDetour5(hook_module, site, g_profile.detour_expected_bytes,
                                        &OnCandidateBuilderDetour, g_installed_relay);
    } else if (g_profile.strategy == target::HookStrategy::PagingCountCallPatch) {
        status = target::InstallPagingCallPatch(hook_module, site, g_profile.count_call_offset,
                                                image + g_profile.candidate_count_rva,
                                                &OnPagingCountCall, g_installed_relay);
    }
    if (status == ERROR_SUCCESS) {
        g_installed_site = site;
    }

    g_logger.Log("service", "install %s strategy=%d status=%lu", g_profile.version_name,
                 static_cast<int>(g_profile.strategy), status);
    {
        ipc::ControlView view;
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
    auto publish = [](DWORD value) {
        ipc::ControlView view;
        if (view) {
            view.SetServiceHookResult(static_cast<LONG>(value));
        }
        return value;
    };
    if (!IsImeServiceProcess()) {
        return publish(ERROR_NOT_SUPPORTED);
    }
    std::lock_guard<std::mutex> lock(g_install_mutex);
    if (IsInstalledHookIntact()) {
        return publish(ERROR_SUCCESS);
    }
    return publish(InitializeServiceHook(hook_module));
}

}  // namespace doubao_table::service

#endif
