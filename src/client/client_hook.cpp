#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "client/client_hook.h"

#ifdef _WIN32

#include "common/win_util.h"
#include "core/alias_rule.h"
#include "core/scheme.h"
#include "core/shuangpin.h"
#include "ipc/control_block.h"

#include <imm.h>
#include <msctf.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <string>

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
KeyDownFn g_orig_key_down = nullptr;
KeyUpFn g_orig_key_up = nullptr;
GetCompFn g_orig_get_comp = nullptr;
KeyEventFn g_orig_key_event = nullptr;

std::mutex g_install_mutex;
std::atomic<bool> g_client_installed{false};

// Full-pinyin bridge translation state (protected by g_bridge_mutex).
std::mutex g_bridge_mutex;
std::string g_sent_letters;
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
    if (!comp || comp_capacity <= 0 || raw.empty()) {
        return;
    }
    const int length = static_cast<int>(
        std::min<std::size_t>(raw.size(), static_cast<std::size_t>(comp_capacity - 1)));
    std::memcpy(comp, raw.data(), static_cast<std::size_t>(length));
    comp[length] = '\0';
    if (comp_length) {
        *comp_length = length;
    }
    if (cursor) {
        *cursor = length;
    }
}

int __cdecl HookGetComp(const char* pipe, char* output, int capacity, int* cursor) {
    ipc::ControlView control;
    if (control && (control.alias_enabled() || control.full_pinyin_bridge())) {
        const std::string keys = control.raw_keys();
        if (!keys.empty() && output && capacity > 0) {
            const int length = static_cast<int>(
                std::min<std::size_t>(keys.size(), static_cast<std::size_t>(capacity - 1)));
            std::memcpy(output, keys.data(), static_cast<std::size_t>(length));
            output[length] = '\0';
            if (cursor) {
                *cursor = length;
            }
            return length;
        }
    }
    return g_orig_get_comp(pipe, output, capacity, cursor);
}

int __cdecl HookKeyDown(const char* pipe, int key, unsigned long long timestamp,
                        const char* process) {
    return g_orig_key_down(pipe, key, timestamp, process);
}

int __cdecl HookKeyUp(const char* pipe, int key) {
    return g_orig_key_up(pipe, key);
}

// Incrementally rewrite Doubao's Full-Pinyin composition so it matches `target_letters`.
// Monotonic prefix extensions only append new letters (zero flicker); divergences
// (such as backspace or switching from double-pinyin to initials sentence like wjyglz)
// cleanly rebuild via RPC without emitting synthetic keyboard events.
int SyncFullPinyinComposition(const char* pipe, int key, unsigned long long timestamp,
                              const char* process, int arg5, int arg6, int arg7, int arg8,
                              unsigned char arg9, const std::string& raw,
                              const std::string& target_letters,
                              char* commit, int commit_capacity, int* commit_length,
                              char* comp, int comp_capacity, int* comp_length, int* cursor) {
    std::string previous;
    {
        std::lock_guard<std::mutex> lock(g_bridge_mutex);
        previous = g_sent_letters;
    }

    if (target_letters.empty()) {
        int res = g_orig_key_event(pipe, key, timestamp, process, arg5, arg6, arg7, arg8, arg9,
                                   commit, commit_capacity, commit_length, comp, comp_capacity,
                                   comp_length, cursor);
        std::lock_guard<std::mutex> lock(g_bridge_mutex);
        g_sent_letters.clear();
        return res;
    }

    std::size_t common = 0;
    if (key != VK_BACK) {
        while (common < previous.size() && common < target_letters.size() &&
               previous[common] == target_letters[common]) {
            ++common;
        }
    }

    int result = 0;
    if (common != previous.size()) {
        for (std::size_t i = 0; i < previous.size(); ++i) {
            result = g_orig_key_event(pipe, VK_BACK, timestamp, process, arg5, arg6, arg7, arg8,
                                      arg9, commit, commit_capacity, commit_length, comp,
                                      comp_capacity, comp_length, cursor);
        }
        common = 0;
    }

    for (std::size_t i = common; i < target_letters.size(); ++i) {
        const char ch = target_letters[i];
        if (ch < 'a' || ch > 'z') {
            continue;
        }
        const int vk = static_cast<int>(ch - 'a' + 'A');
        result = g_orig_key_event(pipe, vk, timestamp, process, arg5, arg6, arg7, arg8, arg9,
                                  commit, commit_capacity, commit_length, comp, comp_capacity,
                                  comp_length, cursor);
    }

    {
        std::lock_guard<std::mutex> lock(g_bridge_mutex);
        g_sent_letters = target_letters;
    }

    // Show user's original shuangpin keys in the inline composition text.
    WriteRawCompDisplay(raw, comp, comp_capacity, comp_length, cursor);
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
            if (!raw.empty()) {
                const auto expansion = core::ExpandForFullPinyin(
                    raw, g_aliases, g_scheme.aux_enabled, g_scheme.aux_base_len);
                if (!expansion.letters.empty()) {
                    return SyncFullPinyinComposition(
                        pipe, key, timestamp, process, arg5, arg6, arg7, arg8, arg9, raw,
                        expansion.letters, commit, commit_capacity, commit_length, comp,
                        comp_capacity, comp_length, cursor);
                }
            } else if (key == VK_BACK) {
                std::lock_guard<std::mutex> lock(g_bridge_mutex);
                g_sent_letters.clear();
            }
        } else {
            const bool ends_comp = key == VK_SPACE || key == VK_RETURN || key == VK_ESCAPE ||
                                   (key >= '1' && key <= '9') || key == VK_OEM_1 ||
                                   key == VK_OEM_7 || key == VK_SHIFT || key == VK_LSHIFT ||
                                   key == VK_RSHIFT;
            if (ends_comp) {
                std::lock_guard<std::mutex> lock(g_bridge_mutex);
                g_sent_letters.clear();
            }
        }
    } else {
        std::lock_guard<std::mutex> lock(g_bridge_mutex);
        if (!g_sent_letters.empty()) {
            g_sent_letters.clear();
        }
    }

    return g_orig_key_event(pipe, key, timestamp, process, arg5, arg6, arg7, arg8, arg9, commit,
                            commit_capacity, commit_length, comp, comp_capacity, comp_length,
                            cursor);
}

struct ImportHook {
    const char* name;
    void* replacement;
    void* original = nullptr;
    void** slot = nullptr;
};

ImportHook g_client_hooks[] = {
    {"RpcPipe_KeyDown", reinterpret_cast<void*>(&HookKeyDown)},
    {"RpcPipe_KeyUp", reinterpret_cast<void*>(&HookKeyUp)},
    {"RpcPipe_KeyEvent", reinterpret_cast<void*>(&HookKeyEvent)},
    {"RpcPipe_GetCompTextUtf8", reinterpret_cast<void*>(&HookGetComp)},
};

bool FindKeyImports(HMODULE core_mod, HMODULE rpc_mod) {
    auto* base = reinterpret_cast<unsigned char*>(core_mod);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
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
            for (auto& hook : g_client_hooks) {
                if (std::strcmp(entry->Name, hook.name) == 0) {
                    hook.slot = reinterpret_cast<void**>(&slots->u1.Function);
                    hook.original = reinterpret_cast<void*>(GetProcAddress(rpc_mod, hook.name));
                }
            }
        }
        for (const auto& hook : g_client_hooks) {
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
    if (!VirtualProtect(hook.slot, sizeof(void*), PAGE_READWRITE, &protection)) {
        return false;
    }
    void* current = InterlockedCompareExchangePointer(hook.slot, replacement, expected);
    if (current != expected) {
        InterlockedExchangePointer(hook.slot, replacement);
    }
    DWORD unused = 0;
    VirtualProtect(hook.slot, sizeof(void*), protection, &unused);
    return true;
}

}  // namespace

void SetSelfModule(HMODULE module) {
    g_self_module = module;
}

HMODULE SelfModule() {
    return g_self_module;
}

void PublishCompositionState() {
    bool active = TsfCompositionActive();
    if (!active) {
        const HWND focus = GetFocus();
        if (focus) {
            const HIMC ctx = ImmGetContext(focus);
            if (ctx) {
                active = ImmGetCompositionStringW(ctx, GCS_COMPSTR, nullptr, 0) > 0;
                ImmReleaseContext(focus, ctx);
            }
        }
    }
    ipc::ControlView control;
    if (control) {
        control.SetCompositionActive(active);
    }
}

void EnsureClientHook() {
    if (g_client_installed.load(std::memory_order_acquire)) {
        return;
    }
    HMODULE core_mod = GetModuleHandleW(L"tsf-oime-core.dll");
    HMODULE rpc_mod = GetModuleHandleW(L"doubaoime-rpc-new.dll");
    if (!core_mod || !rpc_mod) {
        return;
    }
    std::lock_guard<std::mutex> lock(g_install_mutex);
    if (g_client_installed.load(std::memory_order_relaxed) || !FindKeyImports(core_mod, rpc_mod)) {
        return;
    }
    g_orig_key_down = reinterpret_cast<KeyDownFn>(g_client_hooks[0].original);
    g_orig_key_up = reinterpret_cast<KeyUpFn>(g_client_hooks[1].original);
    g_orig_key_event = reinterpret_cast<KeyEventFn>(g_client_hooks[2].original);
    g_orig_get_comp = reinterpret_cast<GetCompFn>(g_client_hooks[3].original);

    std::size_t patched = 0;
    for (const auto& hook : g_client_hooks) {
        if (!ReplaceImport(hook, hook.original, hook.replacement)) {
            while (patched != 0) {
                const auto& prev = g_client_hooks[--patched];
                ReplaceImport(prev, prev.replacement, prev.original);
            }
            return;
        }
        ++patched;
    }
    g_hooked_core = core_mod;
    g_client_installed.store(true, std::memory_order_release);
}

void UninstallClientHook() {
    if (!g_client_installed.load(std::memory_order_acquire)) {
        return;
    }
    if (GetModuleHandleW(L"tsf-oime-core.dll") != g_hooked_core) {
        return;
    }
    for (const auto& hook : g_client_hooks) {
        ReplaceImport(hook, hook.replacement, hook.original);
    }
    g_client_installed.store(false, std::memory_order_release);
}

}  // namespace doubao_table::client

#endif
