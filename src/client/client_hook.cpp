#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "client/client_hook.h"

#ifdef _WIN32

#include "common/win_util.h"
#include "core/alias_rule.h"
#include "core/bridge_session.h"
#include "core/scheme.h"
#include "core/shuangpin.h"
#include "ipc/control_block.h"

#include <imm.h>
#include <msctf.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <type_traits>
#include <unordered_map>

namespace doubao_table::client {
namespace {

using KeyDownFn = int(__cdecl*)(const char*, int, unsigned long long, const char*);
using KeyUpFn = int(__cdecl*)(const char*, int);
using GetCompFn = int(__cdecl*)(const char*, char*, int, int*);
using KeyEventFn = int(__cdecl*)(const char*, int, unsigned long long, const char*,
                                 int, int, int, int, unsigned char,
                                 char*, int, int*, char*, int, int*, int*);

HMODULE g_self_module = nullptr;
HMODULE g_hooked_core = nullptr;
std::uint64_t g_hooked_core_identity = 0;
std::atomic<KeyDownFn> g_orig_key_down{nullptr};
std::atomic<KeyUpFn> g_orig_key_up{nullptr};
std::atomic<GetCompFn> g_orig_get_comp{nullptr};
std::atomic<KeyEventFn> g_orig_key_event{nullptr};

std::mutex g_install_mutex;
bool g_client_installed = false;

// Per-pipe calibrated bridge sessions; g_bridge_mutex serializes the entire
// read-calibrate-replay-update sequence for thread safety.
// tl_in_bridge_sync prevents same-thread re-entry into PublishCompositionState
// while an internal RPC call (e.g. VK_ESCAPE cancel or letter replay) runs.
std::mutex g_bridge_mutex;
std::unordered_map<std::string, core::BridgeSession> g_sessions;
thread_local bool tl_in_bridge_sync = false;

// Saved owner (pid, root HWND) of the currently active composition so that
// active -> inactive transitions always target the original composition owner
// even if mouse focus has already moved to another window.
struct CompositionOwner {
    bool active = false;
    DWORD pid = 0;
    HWND hwnd = nullptr;
};
std::mutex g_comp_owner_mutex;
CompositionOwner g_comp_owner{};

std::once_flag g_scheme_once;
core::Scheme g_scheme = core::DefaultJdeScheme();
core::AliasEngine g_aliases;

void EnsureSchemeLoaded() {
    std::call_once(g_scheme_once, [] {
        g_scheme = core::DefaultJdeScheme();
        const std::wstring dir = common::ModuleDirectoryOf(g_self_module);
        if (!dir.empty()) {
            core::LoadSchemeOverridesFile(std::filesystem::path(dir) / L"scheme.ini", g_scheme);
        }
        g_aliases = core::AliasEngine(g_scheme);
    });
}

bool IsLetterKey(int key) {
    return key >= 'A' && key <= 'Z';
}

std::string PipeKey(const char* pipe) {
    return pipe ? std::string(pipe) : std::string();
}

void InvalidateAllSessions() {
    std::lock_guard<std::mutex> lock(g_bridge_mutex);
    g_sessions.clear();
}

void ResetPipeSession(const char* pipe) {
    std::lock_guard<std::mutex> lock(g_bridge_mutex);
    const auto it = g_sessions.find(PipeKey(pipe));
    if (it != g_sessions.end()) {
        core::ResetBridgeSession(it->second);
    }
}

std::string ReadRealComposition(const char* pipe) {
    const auto get_comp = g_orig_get_comp.load();
    if (!get_comp) {
        return {};
    }
    char buf[4096]{};
    int cursor = 0;
    const int length = get_comp(pipe, buf, static_cast<int>(sizeof(buf)), &cursor);
    if (length <= 0) {
        return {};
    }
    const std::size_t clamped =
        std::min<std::size_t>(static_cast<std::size_t>(length), sizeof(buf) - 1);
    return std::string(buf, clamped);
}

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
            ITfDocumentMgr* doc_manager = nullptr;
            if (SUCCEEDED(thread_manager->GetFocus(&doc_manager)) && doc_manager) {
                ITfContext* context = nullptr;
                if (SUCCEEDED(doc_manager->GetTop(&context)) && context) {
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
                doc_manager->Release();
            }
            thread_manager->Release();
        }
        if (uninit) {
            CoUninitialize();
        }
    }
    return active;
}

void WriteRawCompDisplay(const std::string& raw, char* comp, int comp_capacity,
                         int* comp_length, int* cursor) {
    if (!comp || comp_capacity <= 0) {
        return;
    }
    const int length = static_cast<int>(
        std::min<std::size_t>(raw.size(), static_cast<std::size_t>(comp_capacity - 1)));
    if (length > 0) {
        std::memcpy(comp, raw.data(), static_cast<std::size_t>(length));
    }
    comp[length] = '\0';
    if (comp_length) {
        *comp_length = length;
    }
    if (cursor) {
        *cursor = length;
    }
}

void ClearTextBuffer(char* buf, int capacity, int* length) {
    if (buf && capacity > 0) {
        buf[0] = '\0';
    }
    if (length) {
        *length = 0;
    }
}

int __cdecl HookGetComp(const char* pipe, char* output, int capacity, int* cursor) {
    const int real_len = g_orig_get_comp.load()(pipe, output, capacity, cursor);
    if (real_len <= 0) {
        // Real composition is empty: never fabricate raw echo over an idle window.
        return real_len;
    }
    ipc::ControlView control;
    if (!control || !output || capacity <= 0) {
        return real_len;
    }

    std::string display_raw;
    if (control.full_pinyin_bridge()) {
        // In bridge mode, extend per-pipe session isolation to display echo:
        // only show the raw buffer bound to this pipe and current generation.
        const auto current_gen = static_cast<std::uint64_t>(control.composition_generation());
        if (!tl_in_bridge_sync) {
            std::lock_guard<std::mutex> lock(g_bridge_mutex);
            const auto it = g_sessions.find(PipeKey(pipe));
            if (it != g_sessions.end() && it->second.active &&
                it->second.generation == current_gen && !it->second.raw.empty()) {
                display_raw = it->second.raw;
            }
        }
    } else if (control.alias_enabled()) {
        display_raw = control.raw_keys();
    }

    if (!display_raw.empty()) {
        const int length = static_cast<int>(
            std::min<std::size_t>(display_raw.size(), static_cast<std::size_t>(capacity - 1)));
        std::memcpy(output, display_raw.data(), static_cast<std::size_t>(length));
        output[length] = '\0';
        if (cursor) {
            *cursor = length;
        }
        return length;
    }
    return real_len;
}

int __cdecl HookKeyDown(const char* pipe, int key, unsigned long long timestamp,
                        const char* process) {
    return g_orig_key_down.load()(pipe, key, timestamp, process);
}

int __cdecl HookKeyUp(const char* pipe, int key) {
    return g_orig_key_up.load()(pipe, key);
}

// Calibrated per-pipe bridge sync:
// 1. Reads Doubao's real composition via g_orig_get_comp()
// 2. Plans minimal safe action via core::PlanBridgeSync()
// 3. Uses VK_ESCAPE into private buffers (never blind N backspaces) when resetting
// 4. Replays only delta on monotonic prefix, or full target on empty/reset
// 5. Updates session state and raw display echo only while active.
int SyncFullPinyinComposition(const char* pipe, int key, unsigned long long timestamp,
                              const char* process, int arg5, int arg6, int arg7, int arg8,
                              unsigned char arg9, std::uint64_t generation,
                              const std::string& raw, const std::string& target_letters,
                              char* commit, int commit_capacity, int* commit_length,
                              char* comp, int comp_capacity, int* comp_length, int* cursor) {
    std::lock_guard<std::mutex> lock(g_bridge_mutex);
    struct SyncReentryGuard {
        bool& flag;
        explicit SyncReentryGuard(bool& f) : flag(f) { flag = true; }
        ~SyncReentryGuard() { flag = false; }
    } sync_guard(tl_in_bridge_sync);

    auto& session = g_sessions[PipeKey(pipe)];

    const std::string actual_comp = ReadRealComposition(pipe);
    const core::BridgeSyncDecision decision = core::PlanBridgeSync(
        session, generation, actual_comp, target_letters, key == VK_BACK);

    const auto key_event = g_orig_key_event.load();
    int result = 1;
    if (decision.cancel_existing) {
        char private_commit[0x400]{};
        char private_comp[0x400]{};
        int private_commit_len = 0;
        int private_comp_len = 0;
        int private_cursor = 0;
        result = key_event(pipe, VK_ESCAPE, timestamp, process, arg5, arg6, arg7, arg8, arg9,
                           private_commit, sizeof(private_commit), &private_commit_len,
                           private_comp, sizeof(private_comp), &private_comp_len, &private_cursor);
    }

    if (decision.letters_to_send.empty()) {
        ClearTextBuffer(commit, commit_capacity, commit_length);
        if (!decision.needs_raw_display) {
            ClearTextBuffer(comp, comp_capacity, comp_length);
            if (cursor) {
                *cursor = 0;
            }
        }
    } else {
        for (const char ch : decision.letters_to_send) {
            if (ch < 'a' || ch > 'z') {
                continue;
            }
            const int vk = static_cast<int>(ch - 'a' + 'A');
            result = key_event(pipe, vk, timestamp, process, arg5, arg6, arg7, arg8, arg9,
                               commit, commit_capacity, commit_length, comp, comp_capacity,
                               comp_length, cursor);
        }
    }

    core::CommitBridgeSync(session, generation, raw, target_letters);
    if (decision.needs_raw_display) {
        WriteRawCompDisplay(raw, comp, comp_capacity, comp_length, cursor);
    }
    return result;
}

int __cdecl HookKeyEvent(const char* pipe, int key, unsigned long long timestamp,
                         const char* process, int arg5, int arg6, int arg7, int arg8,
                         unsigned char arg9, char* commit, int commit_capacity,
                         int* commit_length, char* comp, int comp_capacity,
                         int* comp_length, int* cursor) {
    ipc::ControlView control;
    if (control && control.insert_enabled() && control.full_pinyin_bridge()) {
        const bool shift = (GetAsyncKeyState(VK_SHIFT) & 0x8000) != 0;
        const bool caps = (GetKeyState(VK_CAPITAL) & 1) != 0;
        const bool ctrl_alt = (GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0 ||
                              (GetAsyncKeyState(VK_MENU) & 0x8000) != 0;

        if ((IsLetterKey(key) && !shift && !caps && !ctrl_alt) || key == VK_BACK) {
            EnsureSchemeLoaded();
            const std::string raw = control.raw_keys();
            const auto generation = static_cast<std::uint64_t>(control.composition_generation());
            if (!raw.empty()) {
                const auto expansion = core::ExpandForFullPinyin(
                    raw, g_aliases, g_scheme.aux_enabled, g_scheme.aux_base_len);
                if (!expansion.letters.empty()) {
                    return SyncFullPinyinComposition(
                        pipe, key, timestamp, process, arg5, arg6, arg7, arg8, arg9, generation,
                        raw, expansion.letters, commit, commit_capacity, commit_length, comp,
                        comp_capacity, comp_length, cursor);
                }
            } else if (key == VK_BACK) {
                // Backspace emptied raw keys: cancel active Doubao composition if non-empty,
                // never backspace past an empty composition.
                return SyncFullPinyinComposition(
                    pipe, key, timestamp, process, arg5, arg6, arg7, arg8, arg9, generation,
                    std::string(), std::string(), commit, commit_capacity, commit_length, comp,
                    comp_capacity, comp_length, cursor);
            }
        }

        const bool ends_comp = key == VK_SPACE || key == VK_RETURN || key == VK_ESCAPE ||
                               (key >= '1' && key <= '9') || key == VK_OEM_1 ||
                               key == VK_OEM_7 || key == VK_SHIFT || key == VK_LSHIFT ||
                               key == VK_RSHIFT;
        if (ends_comp) {
            // Let original RPC finish committing/cancelling FIRST, then clear session.
            struct SessionResetGuard {
                const char* p;
                ~SessionResetGuard() { ResetPipeSession(p); }
            } reset_guard{pipe};
            return g_orig_key_event.load()(pipe, key, timestamp, process, arg5, arg6, arg7, arg8,
                                           arg9, commit, commit_capacity, commit_length, comp,
                                           comp_capacity, comp_length, cursor);
        }
    } else {
        InvalidateAllSessions();
    }

    return g_orig_key_event.load()(pipe, key, timestamp, process, arg5, arg6, arg7, arg8, arg9,
                                   commit, commit_capacity, commit_length, comp, comp_capacity,
                                   comp_length, cursor);
}

struct ImportHook {
    const char* name;
    void* replacement;
    void* original = nullptr;
    void* volatile* slot = nullptr;
};

std::array<ImportHook, 4> g_client_hooks{{
    {"RpcPipe_KeyDown", reinterpret_cast<void*>(&HookKeyDown)},
    {"RpcPipe_KeyUp", reinterpret_cast<void*>(&HookKeyUp)},
    {"RpcPipe_KeyEvent", reinterpret_cast<void*>(&HookKeyEvent)},
    {"RpcPipe_GetCompTextUtf8", reinterpret_cast<void*>(&HookGetComp)},
}};

const IMAGE_NT_HEADERS* CoreImageHeaders(HMODULE core_mod) {
    const auto* base = reinterpret_cast<const unsigned char*>(core_mod);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    return reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
}

std::uint64_t CoreImageIdentity(HMODULE core_mod) {
    const auto* nt = CoreImageHeaders(core_mod);
    return (static_cast<std::uint64_t>(nt->FileHeader.TimeDateStamp) << 32) |
           nt->OptionalHeader.SizeOfImage;
}

bool FindKeyImports(HMODULE core_mod, HMODULE rpc_mod, std::array<ImportHook, 4>& hooks) {
    for (auto& hook : hooks) {
        hook.slot = nullptr;
        hook.original = nullptr;
    }
    auto* base = reinterpret_cast<unsigned char*>(core_mod);
    const auto* nt = CoreImageHeaders(core_mod);
    const DWORD rva =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (!rva) {
        return false;
    }
    for (auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + rva); desc->Name;
         ++desc) {
        const auto* library = reinterpret_cast<const char*>(base + desc->Name);
        if (_stricmp(library, "doubaoime-rpc-new.dll") != 0 || !desc->OriginalFirstThunk) {
            continue;
        }
        auto* names = reinterpret_cast<const IMAGE_THUNK_DATA*>(base + desc->OriginalFirstThunk);
        auto* slots = reinterpret_cast<IMAGE_THUNK_DATA*>(base + desc->FirstThunk);
        for (; names->u1.AddressOfData; ++names, ++slots) {
            if (IMAGE_SNAP_BY_ORDINAL(names->u1.Ordinal)) {
                continue;
            }
            const auto* entry =
                reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(base + names->u1.AddressOfData);
            for (auto& hook : hooks) {
                if (std::strcmp(entry->Name, hook.name) == 0) {
                    hook.slot = reinterpret_cast<void* volatile*>(&slots->u1.Function);
                    hook.original = reinterpret_cast<void*>(GetProcAddress(rpc_mod, hook.name));
                }
            }
        }
        for (const auto& hook : hooks) {
            if (!hook.slot || !hook.original) {
                return false;
            }
        }
        return true;
    }
    return false;
}

bool ReplaceImport(const ImportHook& hook, void* expected, void* replacement) {
    DWORD protection = 0;
    auto* slot_address = const_cast<void**>(hook.slot);
    if (*hook.slot != expected ||
        !VirtualProtect(slot_address, sizeof(void*), PAGE_READWRITE, &protection)) {
        return false;
    }
    void* current = InterlockedCompareExchangePointer(hook.slot, replacement, expected);
    DWORD unused = 0;
    VirtualProtect(slot_address, sizeof(void*), protection, &unused);
    return current == expected;
}

}  // namespace

void SetSelfModule(HMODULE module) {
    g_self_module = module;
}

HMODULE SelfModule() {
    return g_self_module;
}

void PublishCompositionState() {
    if (tl_in_bridge_sync) {
        // Do not re-enter g_bridge_mutex or emit spurious external resets while
        // SyncFullPinyinComposition is performing an internal Esc/replay.
        return;
    }
    const HWND focus = GetFocus();
    bool active = TsfCompositionActive();
    if (!active && focus) {
        const HIMC ctx = ImmGetContext(focus);
        if (ctx) {
            active = ImmGetCompositionStringW(ctx, GCS_COMPSTR, nullptr, 0) > 0;
            ImmReleaseContext(focus, ctx);
        }
    }

    HWND owner_hwnd = focus ? GetAncestor(focus, GA_ROOT) : nullptr;
    if (!owner_hwnd) {
        owner_hwnd = GetForegroundWindow();
    }

    CompositionOwner prev_owner{};
    {
        std::lock_guard<std::mutex> lock(g_comp_owner_mutex);
        prev_owner = g_comp_owner;
        if (active) {
            g_comp_owner.active = true;
            g_comp_owner.pid = GetCurrentProcessId();
            if (owner_hwnd) {
                g_comp_owner.hwnd = owner_hwnd;
            }
        } else {
            g_comp_owner.active = false;
            g_comp_owner.pid = 0;
            g_comp_owner.hwnd = nullptr;
        }
    }

    if (!active) {
        InvalidateAllSessions();
    }
    ipc::ControlView control;
    if (control) {
        control.SetCompositionActive(active);
        // Emit an external reset using the SAVED composition owner (pid, root HWND)
        // captured while the composition was active, never the post-switch foreground.
        if (prev_owner.active && !active && prev_owner.pid != 0) {
            control.RequestExternalReset(
                prev_owner.pid,
                static_cast<LONG64>(reinterpret_cast<std::uintptr_t>(prev_owner.hwnd)));
        }
    }
}

void EnsureClientHook() {
    HMODULE core_mod = nullptr;
    GetModuleHandleExW(0, L"tsf-oime-core.dll", &core_mod);
    const std::unique_ptr<std::remove_pointer_t<HMODULE>, decltype(&FreeLibrary)> core_ref(
        core_mod, &FreeLibrary);
    std::unique_lock<std::mutex> lock(g_install_mutex);
    if (g_client_installed && core_mod && core_mod == g_hooked_core &&
        CoreImageIdentity(core_mod) == g_hooked_core_identity &&
        std::all_of(g_client_hooks.begin(), g_client_hooks.end(), [](const ImportHook& hook) {
            return *hook.slot == hook.replacement;
        })) {
        return;
    }
    g_client_installed = false;
    if (!core_mod) {
        return;
    }
    auto hooks = g_client_hooks;
    // DLL detach runs under the loader lock. Resolve exports outside our install lock.
    lock.unlock();
    HMODULE rpc_mod = GetModuleHandleW(L"doubaoime-rpc-new.dll");
    if (!rpc_mod || !FindKeyImports(core_mod, rpc_mod, hooks)) {
        return;
    }
    lock.lock();
    g_client_installed = false;
    g_client_hooks = hooks;
    g_hooked_core = core_mod;
    g_hooked_core_identity = CoreImageIdentity(core_mod);
    g_orig_key_down = reinterpret_cast<KeyDownFn>(g_client_hooks[0].original);
    g_orig_key_up = reinterpret_cast<KeyUpFn>(g_client_hooks[1].original);
    g_orig_key_event = reinterpret_cast<KeyEventFn>(g_client_hooks[2].original);
    g_orig_get_comp = reinterpret_cast<GetCompFn>(g_client_hooks[3].original);

    std::array<bool, 4> changed{};
    for (std::size_t i = 0; i < g_client_hooks.size(); ++i) {
        const auto& hook = g_client_hooks[i];
        changed[i] = ReplaceImport(hook, hook.original, hook.replacement);
        if (!changed[i] && *hook.slot != hook.replacement) {
            while (i != 0) {
                const auto& prev = g_client_hooks[--i];
                if (changed[i]) {
                    ReplaceImport(prev, prev.replacement, prev.original);
                }
            }
            return;
        }
    }
    g_client_installed = true;
}

void UninstallClientHook() {
    InvalidateAllSessions();
    HMODULE core_mod = GetModuleHandleW(L"tsf-oime-core.dll");
    std::lock_guard<std::mutex> lock(g_install_mutex);
    g_client_installed = false;
    if (!core_mod || core_mod != g_hooked_core ||
        CoreImageIdentity(core_mod) != g_hooked_core_identity) {
        return;
    }
    for (const auto& hook : g_client_hooks) {
        ReplaceImport(hook, hook.replacement, hook.original);
    }
}

}  // namespace doubao_table::client

#endif
