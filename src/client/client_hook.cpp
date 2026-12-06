#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "client/client_hook.h"

#ifdef _WIN32

#include "common/log.h"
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
#include <iterator>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <unordered_map>

namespace doubao_table::client {
namespace {

using common::DiagCode;
using core::BridgeEchoSource;
using core::BridgeResetReason;
using core::BridgeRoute;
using core::ClientInterfaceStage;
using core::ClientMessageClass;
using core::ClientUninstallSource;
using core::DiagEventId;
using core::DiagLevel;
using core::IpcReadSlot;
using core::ProbeResultCode;
using core::TsfProbeStage;
constexpr auto kFlight = core::kDiagFlagFlightOnly;

void Emit(const ipc::ControlView& view, DiagEventId id, DiagLevel level,
          common::DiagFields items = {}, std::uint16_t flags = 0) {
    common::EmitDiagEvent(view, core::DiagRole::Client, id, level, items, flags);
}

alignas(8) volatile LONG64 g_seen_session = 0;
alignas(8) volatile LONG64 g_reset_request = 0;

void ObserveClientView(const ipc::ControlView& view) {
    common::ObserveDiagView(view, core::DiagRole::Client);
    if (!view) {
        return;
    }
    const auto session = static_cast<LONG64>(view.session_id());
    if (ipc::ReadLong64(g_seen_session) != session &&
        InterlockedExchange64(&g_seen_session, session) != session) {
        Emit(view, DiagEventId::ClientSeen, DiagLevel::Info, {common::ProcessCreationTime()});
    }
}

using KeyDownFn = int(__cdecl*)(const char*, int, unsigned long long, const char*);
using KeyUpFn = int(__cdecl*)(const char*, int);
using GetCompFn = int(__cdecl*)(const char*, char*, int, int*);
using KeyEventFn = int(__cdecl*)(const char*, int, unsigned long long, const char*, int, int, int,
                                 int, unsigned char, char*, int, int*, char*, int, int*, int*);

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

// A host's GUI threads can observe different TSF documents.
thread_local core::CompositionTracker g_comp_owner;
thread_local bool tl_probing_composition = false;
thread_local std::uint64_t tl_observed_session = 0;
thread_local auto tl_last_message_class = ClientMessageClass::None;

std::once_flag g_scheme_once;
core::Scheme g_scheme = core::DefaultJdeScheme();
core::AliasEngine g_aliases;

void EnsureSchemeLoaded(const ipc::ControlView& control) {
    std::call_once(g_scheme_once, [&control] {
        g_scheme = core::DefaultJdeScheme();
        auto dir = control.ReadDataDirectory();
        if (dir.empty()) {
            dir = common::ModuleDirectoryOf(g_self_module);
        }
        if (!dir.empty()) {
            core::LoadSchemeOverridesFile(std::filesystem::path(dir) / L"scheme.ini", g_scheme);
        }
        g_aliases = core::AliasEngine(g_scheme);
    });
}

bool IsLetterKey(int key) { return key >= 'A' && key <= 'Z'; }

std::string PipeKey(const char* pipe) { return pipe ? std::string(pipe) : std::string(); }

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

using core::CompositionProbeState;

template <typename Interface>
struct ComPtr {
    Interface* ptr = nullptr;

    ~ComPtr() {
        if (ptr) {
            ptr->Release();
        }
    }
    Interface* operator->() const { return ptr; }
};

struct CompositionProbeDetails {
    CompositionProbeState state = CompositionProbeState::Unknown;
    HRESULT hresult = E_FAIL;
    TsfProbeStage stage = TsfProbeStage::Complete;
};

CompositionProbeDetails ProbeTsfComposition() {
    const HRESULT init = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    if (FAILED(init)) {
        return {CompositionProbeState::Unknown, init, TsfProbeStage::InitializeApartment};
    }
    struct Apartment {
        ~Apartment() { CoUninitialize(); }
    } apartment;

    ComPtr<ITfThreadMgr> thread_manager;
    const HRESULT create =
        CoCreateInstance(CLSID_TF_ThreadMgr, nullptr, CLSCTX_INPROC_SERVER, IID_ITfThreadMgr,
                         reinterpret_cast<void**>(&thread_manager.ptr));
    if (FAILED(create) || !thread_manager.ptr) {
        return {CompositionProbeState::Unknown, create, TsfProbeStage::CreateThreadManager};
    }
    ComPtr<ITfDocumentMgr> document;
    const HRESULT focus = thread_manager->GetFocus(&document.ptr);
    if (FAILED(focus) || !document.ptr) {
        return {CompositionProbeState::Unknown, focus, TsfProbeStage::GetFocus};
    }
    ComPtr<ITfContext> context;
    const HRESULT top = document->GetTop(&context.ptr);
    if (FAILED(top) || !context.ptr) {
        return {CompositionProbeState::Unknown, top, TsfProbeStage::GetTop};
    }
    ComPtr<ITfContextOwnerCompositionServices> services;
    const HRESULT query = context->QueryInterface(IID_ITfContextOwnerCompositionServices,
                                                  reinterpret_cast<void**>(&services.ptr));
    if (FAILED(query) || !services.ptr) {
        return {CompositionProbeState::Unknown, query, TsfProbeStage::QueryCompositionServices};
    }
    ComPtr<IEnumITfCompositionView> views;
    const HRESULT enumerate = services->EnumCompositions(&views.ptr);
    if (FAILED(enumerate) || !views.ptr) {
        return {CompositionProbeState::Unknown, enumerate, TsfProbeStage::EnumerateCompositions};
    }
    ComPtr<ITfCompositionView> view;
    ULONG fetched = 0;
    const HRESULT next = views->Next(1, &view.ptr, &fetched);
    if (next == S_OK && fetched == 1 && view.ptr) {
        return {CompositionProbeState::Active, next, TsfProbeStage::Complete};
    }
    if (next == S_FALSE && fetched == 0 && !view.ptr) {
        return {CompositionProbeState::Inactive, next, TsfProbeStage::Complete};
    }
    return {CompositionProbeState::Unknown, next, TsfProbeStage::NextComposition};
}

struct ImmProbe {
    CompositionProbeState state = CompositionProbeState::Unknown;
    bool queried = false;
    LONG bytes = 0;
};

ImmProbe ProbeImmComposition(HWND focus) {
    const HIMC context = focus ? ImmGetContext(focus) : nullptr;
    if (!context) {
        return {};
    }
    const LONG bytes = ImmGetCompositionStringW(context, GCS_COMPSTR, nullptr, 0);
    ImmReleaseContext(focus, context);
    const auto result =
        bytes > 0 ? CompositionProbeState::Active
                  : (bytes == 0 ? CompositionProbeState::Inactive : CompositionProbeState::Unknown);
    return {result, true, bytes};
}

ProbeResultCode ProbeCode(CompositionProbeState state) {
    if (state == CompositionProbeState::Active) {
        return ProbeResultCode::Active;
    }
    if (state == CompositionProbeState::Inactive) {
        return ProbeResultCode::Inactive;
    }
    return ProbeResultCode::Unknown;
}

std::uint64_t WindowId(HWND window) { return reinterpret_cast<std::uintptr_t>(window); }

void WriteRawCompDisplay(const std::string& raw, char* comp, int comp_capacity, int* comp_length,
                         int* cursor) {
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
    ObserveClientView(control);
    if (!control || !output || capacity <= 0) {
        return real_len;
    }

    std::string display_raw;
    auto source = BridgeEchoSource::Native;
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
                source = BridgeEchoSource::BridgeSession;
            }
        }
    } else if (control.alias_enabled()) {
        display_raw = control.raw_keys();
        if (!display_raw.empty()) {
            source = BridgeEchoSource::Alias;
        }
    }

    if (!display_raw.empty()) {
        const int length = static_cast<int>(
            std::min<std::size_t>(display_raw.size(), static_cast<std::size_t>(capacity - 1)));
        std::memcpy(output, display_raw.data(), static_cast<std::size_t>(length));
        output[length] = '\0';
        if (cursor) {
            *cursor = length;
        }
        Emit(control, DiagEventId::BridgeEcho, DiagLevel::Trace,
             {DiagCode(real_len), DiagCode(length), DiagCode(capacity), DiagCode(source),
              control.composition_generation()});
        return length;
    }
    Emit(control, DiagEventId::BridgeEcho, DiagLevel::Trace,
         {DiagCode(real_len), DiagCode(real_len), DiagCode(capacity),
          DiagCode(BridgeEchoSource::Native), control.composition_generation()});
    return real_len;
}

int __cdecl HookKeyDown(const char* pipe, int key, unsigned long long timestamp,
                        const char* process) {
    return g_orig_key_down.load()(pipe, key, timestamp, process);
}

int __cdecl HookKeyUp(const char* pipe, int key) { return g_orig_key_up.load()(pipe, key); }

void ReportBridgeSync(const ipc::ControlView& control, const core::BridgeSyncDecision& decision,
                      std::uint64_t generation, std::size_t actual_length,
                      std::size_t target_length, std::size_t previous_length,
                      bool generation_changed, bool backspace, unsigned replayed, int result) {
    const bool full_replay = target_length != 0 && replayed == target_length;
    namespace mask = core::BridgeActionMask;
    const unsigned actions =
        (decision.cancel_existing ? mask::kCancel : 0u) |
        (generation_changed ? mask::kGenerationChanged : 0u) | (backspace ? mask::kBackspace : 0u) |
        (decision.needs_raw_display ? mask::kRawDisplay : 0u) |
        (full_replay ? mask::kFullReplay : 0u) |
        (decision.reason == core::BridgeSyncReason::EmptyActual ? mask::kEmptyActual : 0u) |
        (decision.reason == core::BridgeSyncReason::Drift ? mask::kDrift : 0u);
    Emit(control, DiagEventId::BridgeSync,
         (actions & mask::kReportAtInfo) != 0 ? DiagLevel::Info : DiagLevel::Trace,
         {generation, actual_length, target_length, previous_length, actions, replayed,
          DiagCode(result), DiagCode(decision.reason)},
         kFlight);
}

// Calibrated per-pipe bridge sync:
// 1. Reads Doubao's real composition via g_orig_get_comp()
// 2. Plans minimal safe action via core::PlanBridgeSync()
// 3. Uses VK_ESCAPE into private buffers (never blind N backspaces) when resetting
// 4. Replays only delta on monotonic prefix, or full target on empty/reset
// 5. Updates session state and raw display echo only while active.
int SyncFullPinyinComposition(const char* pipe, int key, unsigned long long timestamp,
                              const char* process, int arg5, int arg6, int arg7, int arg8,
                              unsigned char arg9, const ipc::ControlView& control,
                              std::uint64_t generation, const std::string& raw,
                              const std::string& target_letters, char* commit, int commit_capacity,
                              int* commit_length, char* comp, int comp_capacity, int* comp_length,
                              int* cursor) {
    std::lock_guard<std::mutex> lock(g_bridge_mutex);
    struct SyncReentryGuard {
        bool& flag;
        explicit SyncReentryGuard(bool& f) : flag(f) { flag = true; }
        ~SyncReentryGuard() { flag = false; }
    } sync_guard(tl_in_bridge_sync);

    auto& session = g_sessions[PipeKey(pipe)];

    const std::string actual_comp = ReadRealComposition(pipe);
    const core::BridgeSyncDecision decision =
        core::PlanBridgeSync(session, generation, actual_comp, target_letters, key == VK_BACK);

    const auto previous_length = session.sent.size();
    const bool generation_changed = session.active && session.generation != generation;
    const auto key_event = g_orig_key_event.load();
    unsigned replayed = 0;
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
            ++replayed;
            result =
                key_event(pipe, vk, timestamp, process, arg5, arg6, arg7, arg8, arg9, commit,
                          commit_capacity, commit_length, comp, comp_capacity, comp_length, cursor);
        }
    }

    core::CommitBridgeSync(session, generation, raw, target_letters);
    if (decision.needs_raw_display) {
        WriteRawCompDisplay(raw, comp, comp_capacity, comp_length, cursor);
    }
    ReportBridgeSync(control, decision, generation, actual_comp.size(), target_letters.size(),
                     previous_length, generation_changed, key == VK_BACK, replayed, result);
    return result;
}

// 把「豆包真正交给应用的上屏串」记进诊断。这是唯一能和屏幕对得上的证据：
// 我们插了候选、它却提交了别的，看这一条就知道提交的是什么。
void EmitCommitTextBytes(std::string_view utf8) {
    std::uint64_t hash = 1469598103934665603ull;
    for (const unsigned char byte : utf8) {
        hash ^= byte;
        hash *= 1099511628211ull;
    }
    std::uint64_t chunks[6] = {};
    for (std::size_t i = 0; i < utf8.size() && i < sizeof(chunks) * 8; ++i) {
        chunks[i / 8] |= static_cast<std::uint64_t>(static_cast<unsigned char>(utf8[i]))
                         << ((i % 8) * 8);
    }
    common::BufferDiagEvent(core::DiagRole::Client, core::DiagEventId::CommitText,
                            core::DiagLevel::Info,
                            {utf8.size(), hash, chunks[0], chunks[1], chunks[2], chunks[3],
                             chunks[4], chunks[5]});
}

int FinishKeyEvent(int result, const char* commit, const int* commit_length) {
    if (commit && commit_length && *commit_length > 0 && *commit_length <= 256) {
        const std::size_t size = static_cast<std::size_t>(*commit_length);
        std::string_view raw(commit, size);
        // RPC 这一路不保证 UTF-8：先验一下，非法就按系统代码页（936）转。
        bool utf8_ok = true;
        for (std::size_t i = 0; i < raw.size() && utf8_ok;) {
            const unsigned char c = static_cast<unsigned char>(raw[i]);
            std::size_t need = 0;
            if (c < 0x80) {
                need = 1;
            } else if ((c & 0xE0) == 0xC0) {
                need = 2;
            } else if ((c & 0xF0) == 0xE0) {
                need = 3;
            } else if ((c & 0xF8) == 0xF0) {
                need = 4;
            } else {
                utf8_ok = false;
            }
            if (utf8_ok && i + need > raw.size()) {
                utf8_ok = false;
            }
            i += need ? need : 1;
        }
        std::string converted;
        if (!utf8_ok) {
            const int wide = MultiByteToWideChar(936, 0, raw.data(), static_cast<int>(raw.size()),
                                                 nullptr, 0);
            if (wide > 0) {
                std::wstring text(static_cast<std::size_t>(wide), L'\0');
                MultiByteToWideChar(936, 0, raw.data(), static_cast<int>(raw.size()), text.data(),
                                    wide);
                const int bytes = WideCharToMultiByte(CP_UTF8, 0, text.data(), wide, nullptr, 0,
                                                      nullptr, nullptr);
                if (bytes > 0) {
                    converted.resize(static_cast<std::size_t>(bytes));
                    WideCharToMultiByte(CP_UTF8, 0, text.data(), wide, converted.data(), bytes,
                                        nullptr, nullptr);
                }
            }
            EmitCommitTextBytes(converted.empty() ? raw : std::string_view(converted));
        } else {
            EmitCommitTextBytes(raw);
        }
    }
    return result;
}

int __cdecl HookKeyEvent(const char* pipe, int key, unsigned long long timestamp,
                         const char* process, int arg5, int arg6, int arg7, int arg8,
                         unsigned char arg9, char* commit, int commit_capacity, int* commit_length,
                         char* comp, int comp_capacity, int* comp_length, int* cursor) {
    ipc::ControlView control;
    ObserveClientView(control);
    if (control && control.insert_enabled() && control.full_pinyin_bridge()) {
        const bool shift = (GetAsyncKeyState(VK_SHIFT) & 0x8000) != 0;
        const bool caps = (GetKeyState(VK_CAPITAL) & 1) != 0;
        const bool ctrl_alt = (GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0 ||
                              (GetAsyncKeyState(VK_MENU) & 0x8000) != 0;

        if ((IsLetterKey(key) && !shift && !caps && !ctrl_alt) || key == VK_BACK) {
            EnsureSchemeLoaded(control);
            const auto snapshot = control.ReadRawSnapshot();
            const auto& raw = snapshot.text;
            const auto status = snapshot.status;
            const auto generation = snapshot.generation;
            const bool busy = status >= core::IpcReadStatus::BusyExhausted;
            thread_local bool previous_busy = false;
            if (busy != previous_busy) {
                Emit(control, DiagEventId::IpcReadResult, busy ? DiagLevel::Warn : DiagLevel::Info,
                     {DiagCode(IpcReadSlot::RawKeys), DiagCode(status), snapshot.attempts,
                      DiagCode(snapshot.version), raw.size(), DiagCode(snapshot.seq)});
                previous_busy = busy;
            }
            if (!raw.empty()) {
                const auto expansion = core::ExpandForFullPinyin(
                    raw, g_aliases, g_scheme.aux_enabled, g_scheme.aux_base_len);
                if (!expansion.letters.empty()) {
                    Emit(control, DiagEventId::BridgeKeyResult, DiagLevel::Trace,
                         {DiagCode(BridgeRoute::Sync), raw.size(), generation, DiagCode(status)});
                    return FinishKeyEvent(
                        SyncFullPinyinComposition(
                            pipe, key, timestamp, process, arg5, arg6, arg7, arg8, arg9, control,
                            generation, raw, expansion.letters, commit, commit_capacity,
                            commit_length, comp, comp_capacity, comp_length, cursor),
                        commit, commit_length);
                }
            } else if (key == VK_BACK) {
                Emit(control, DiagEventId::BridgeKeyResult, DiagLevel::Info,
                     {DiagCode(BridgeRoute::CancelEmptyRaw), 0, generation, DiagCode(status)},
                     kFlight);
                // Backspace emptied raw keys: cancel active Doubao composition if non-empty,
                // never backspace past an empty composition.
                return FinishKeyEvent(
                    SyncFullPinyinComposition(
                        pipe, key, timestamp, process, arg5, arg6, arg7, arg8, arg9, control,
                        generation, std::string(), std::string(), commit, commit_capacity,
                        commit_length, comp, comp_capacity, comp_length, cursor),
                    commit, commit_length);
            }
        }

        const bool ends_comp = key == VK_SPACE || key == VK_RETURN || key == VK_ESCAPE ||
                               (key >= '1' && key <= '9') || key == VK_OEM_1 || key == VK_OEM_7 ||
                               key == VK_SHIFT || key == VK_LSHIFT || key == VK_RSHIFT;
        if (ends_comp) {
            Emit(control, DiagEventId::BridgeSessionReset, DiagLevel::Info,
                 {control.composition_generation(), DiagCode(BridgeResetReason::CommitOrCancel)},
                 kFlight);
            // Let original RPC finish committing/cancelling FIRST, then clear session.
            struct SessionResetGuard {
                const char* p;
                ~SessionResetGuard() { ResetPipeSession(p); }
            } reset_guard{pipe};
            return FinishKeyEvent(
                g_orig_key_event.load()(pipe, key, timestamp, process, arg5, arg6, arg7, arg8, arg9,
                                        commit, commit_capacity, commit_length, comp, comp_capacity,
                                        comp_length, cursor),
                commit, commit_length);
        }
    } else {
        InvalidateAllSessions();
    }

    return FinishKeyEvent(
        g_orig_key_event.load()(pipe, key, timestamp, process, arg5, arg6, arg7, arg8, arg9, commit,
                                commit_capacity, commit_length, comp, comp_capacity, comp_length,
                                cursor),
        commit, commit_length);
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
    const DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (!rva) {
        return false;
    }
    for (auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + rva); desc->Name; ++desc) {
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

bool ReplaceImport(const ImportHook& hook, void* expected, void* replacement,
                   ClientInterfaceStage* stage = nullptr, DWORD* last_error = nullptr) {
    DWORD protection = 0;
    auto* slot_address = const_cast<void**>(hook.slot);
    if (*hook.slot != expected) {
        if (stage) {
            *stage = ClientInterfaceStage::BytesChanged;
        }
        return false;
    }
    if (!VirtualProtect(slot_address, sizeof(void*), PAGE_READWRITE, &protection)) {
        if (last_error) {
            *last_error = GetLastError();
        }
        if (stage) {
            *stage = ClientInterfaceStage::Protect;
        }
        return false;
    }
    void* current = InterlockedCompareExchangePointer(hook.slot, replacement, expected);
    DWORD unused = 0;
    const BOOL restored = VirtualProtect(slot_address, sizeof(void*), protection, &unused);
    if (!restored && last_error) {
        *last_error = GetLastError();
    }
    if (stage) {
        *stage = current != expected ? ClientInterfaceStage::CompareExchange
                                     : (restored ? ClientInterfaceStage::ImportReplaced
                                                 : ClientInterfaceStage::RestoreProtect);
    }
    return current == expected;
}

struct DetachImport {
    std::atomic<void* volatile*> slot{nullptr};
    std::atomic<void*> original{nullptr};
    std::atomic<void*> replacement{nullptr};
};

// Explicit DLL unload needs to restore the four already-known slots under
// the loader lock. Publish only the state needed for that operation.
constexpr unsigned kImportBits[] = {
    core::ClientImportMask::kKeyDown,
    core::ClientImportMask::kKeyUp,
    core::ClientImportMask::kKeyEvent,
    core::ClientImportMask::kGetComposition,
};
static_assert(std::size(kImportBits) == std::tuple_size_v<decltype(g_client_hooks)>);
std::array<DetachImport, std::size(kImportBits)> g_detach_imports;
std::atomic<HMODULE> g_detach_core{nullptr};
std::atomic<std::uint64_t> g_detach_identity{0};

alignas(8) volatile LONG64 g_interface_state = 0;

void ReportCompositionTransition(const ipc::ControlView& control, CompositionProbeState old_state,
                                 CompositionProbeState new_state, std::uint64_t window,
                                 std::uint64_t generation, std::uint32_t owner_pid,
                                 bool published) {
    Emit(control, DiagEventId::CompositionTransition, DiagLevel::Info,
         {DiagCode(ProbeCode(old_state)), DiagCode(ProbeCode(new_state)), window, generation,
          owner_pid, published},
         kFlight);
}

void NoteInterface(unsigned modules, unsigned present, unsigned patched, ClientInterfaceStage stage,
                   unsigned slot, unsigned rollback, DWORD error, bool previously_installed) {
    constexpr unsigned kPresentShift = 2;
    constexpr unsigned kPatchedShift = 6;
    constexpr unsigned kStageShift = 10;
    constexpr unsigned kSlotShift = 14;
    constexpr unsigned kErrorShift = 24;
    const auto key = static_cast<LONG64>(
        1 + modules + (present << kPresentShift) + (patched << kPatchedShift) +
        (DiagCode(stage) << kStageShift) + (slot << kSlotShift) + (DiagCode(error) << kErrorShift));
    if (ipc::ReadLong64(g_interface_state) == key ||
        InterlockedExchange64(&g_interface_state, key) == key) {
        return;
    }
    common::BufferDiagEvent(
        core::DiagRole::Client, DiagEventId::ClientInterfaceState,
        (previously_installed || stage > ClientInterfaceStage::MissingImport) ? DiagLevel::Warn
                                                                              : DiagLevel::Info,
        {modules, present, patched, DiagCode(stage), slot, rollback, error, previously_installed});
}

}  // namespace

void SetSelfModule(HMODULE module) { g_self_module = module; }

HMODULE SelfModule() { return g_self_module; }

void PublishCommitText(void* window) {
    const HWND hwnd = reinterpret_cast<HWND>(window);
    const HIMC context = hwnd ? ImmGetContext(hwnd) : nullptr;
    if (!context) {
        return;
    }
    std::string utf8;
    const LONG bytes = ImmGetCompositionStringW(context, GCS_RESULTSTR, nullptr, 0);
    if (bytes > 0) {
        std::wstring text(static_cast<std::size_t>(bytes) / sizeof(wchar_t), L'\0');
        const LONG copied = ImmGetCompositionStringW(context, GCS_RESULTSTR, text.data(), bytes);
        if (copied > 0) {
            text.resize(static_cast<std::size_t>(copied) / sizeof(wchar_t));
            const int size = WideCharToMultiByte(CP_UTF8, 0, text.data(),
                                                 static_cast<int>(text.size()), nullptr, 0, nullptr,
                                                 nullptr);
            if (size > 0) {
                utf8.resize(static_cast<std::size_t>(size));
                WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                                    utf8.data(), size, nullptr, nullptr);
            }
        }
    }
    ImmReleaseContext(hwnd, context);

    // 诊断参数只有 8 个 64 位槽：长度 + FNV-1a 指纹 + 最多 48 字节原文（小端打包）。
    EmitCommitTextBytes(utf8);
}

void PublishCompositionState(ClientMessageClass message_class) {
    if (tl_in_bridge_sync || tl_probing_composition) {
        return;
    }
    struct ProbeGuard {
        ProbeGuard() { tl_probing_composition = true; }
        ~ProbeGuard() { tl_probing_composition = false; }
    } probing;
    const auto start = common::QueryQpcNow();
    ipc::ControlView control;
    ObserveClientView(control);
    if (!control) {
        return;
    }
    thread_local auto previous_state = CompositionProbeState::Unknown;
    thread_local bool have_previous = false;
    thread_local auto previous_stage = TsfProbeStage::Complete;
    if (tl_observed_session != control.session_id()) {
        g_comp_owner = {};
        tl_observed_session = control.session_id();
        have_previous = false;
    }
    if (message_class == ClientMessageClass::Key) {
        control.MarkClientKeyMessage();
    }
    const auto context = control.ReadCompositionContext();
    const HWND focus = GetFocus();
    const auto tsf = ProbeTsfComposition();
    const bool run_imm = tsf.state != CompositionProbeState::Active;
    const auto imm = run_imm ? ProbeImmComposition(focus) : ImmProbe{};
    const auto state = core::MergeCompositionProbes(tsf.state, imm.state);
    const auto window = common::DiagWindowId(context.window_id, control.session_id());
    const bool changed = !have_previous || previous_state != state;
    const bool stage_changed = !have_previous || tsf.stage != previous_stage;
    if (changed || stage_changed || control.trace_enabled()) {
        Emit(control, DiagEventId::CompositionProbe,
             changed || stage_changed
                 ? (state == CompositionProbeState::Unknown ? DiagLevel::Warn : DiagLevel::Info)
                 : DiagLevel::Trace,
             {DiagCode(ProbeCode(tsf.state)), DiagCode(tsf.hresult), DiagCode(tsf.stage),
              DiagCode(run_imm ? ProbeCode(imm.state) : ProbeResultCode::NotRun),
              imm.queried ? DiagCode(imm.bytes) : DiagCode(INT64_MIN), DiagCode(ProbeCode(state)),
              window, context.generation},
             kFlight);
    }
    const auto old = previous_state;
    previous_state = state;
    previous_stage = tsf.stage;
    have_previous = true;
    const auto elapsed =
        common::QpcElapsedUs(start, common::QueryQpcNow(), control.qpc_frequency());
    if (tl_last_message_class != message_class || elapsed > 15000 || control.trace_enabled()) {
        tl_last_message_class = message_class;
        Emit(control, DiagEventId::ClientMessage, DiagLevel::Info,
             {DiagCode(message_class), 1, elapsed}, kFlight);
    }

    if (state == CompositionProbeState::Unknown) {
        if (changed) {
            ReportCompositionTransition(control, old, state, window, context.generation, 0, false);
        }
        return;
    }
    const HWND foreground = GetForegroundWindow();
    const bool owns_foreground = context.pid == GetCurrentProcessId() &&
                                 context.tid == GetCurrentThreadId() &&
                                 context.window_id == WindowId(foreground) &&
                                 context.generation == control.composition_generation();
    if (state == CompositionProbeState::Active) {
        const bool publish =
            owns_foreground && (!focus || GetAncestor(focus, GA_ROOT) == foreground);
        if (publish) {
            g_comp_owner.Observe(state, context);
            control.SetCompositionActive(true, context.generation);
        }
        if (changed) {
            ReportCompositionTransition(control, old, state, window, context.generation,
                                        publish ? context.pid : 0, publish);
        }
        return;
    }

    const auto ended = g_comp_owner.Observe(state, {});
    const bool publish =
        owns_foreground && (!ended.generation || ended.generation == context.generation);
    if (publish) {
        control.SetCompositionActive(false, context.generation);
    }
    if (changed || ended.generation) {
        ReportCompositionTransition(control, old, state, window, context.generation, ended.pid,
                                    publish);
    }
    if (ended.generation) {
        const auto id = DiagCode(InterlockedIncrement64(&g_reset_request));
        const auto owner = common::DiagWindowId(ended.window_id, control.session_id());
        Emit(control, DiagEventId::ResetRequest, DiagLevel::Info,
             {id, ended.pid, owner, ended.generation, context.pid, control.CanPushReset()},
             kFlight);
        const auto result =
            control.RequestExternalReset(ended.pid, ended.window_id, ended.generation);
        if (result.wait == WAIT_ABANDONED) {
            Emit(control, DiagEventId::ResetRepair, DiagLevel::Warn,
                 {result.wait, result.count_before, result.count_after, result.head_before,
                  result.head_after});
        }
        const bool queued = result.push.seq != 0;
        const auto level = queued ? DiagLevel::Info : DiagLevel::Warn;
        Emit(control, DiagEventId::ResetPush, level,
             {id, DiagCode(result.push.seq), result.wait, result.error,
              common::QpcElapsedUs(0, result.waited_ticks, control.qpc_frequency()),
              DiagCode(result.push.outcome), result.push.depth, DiagCode(result.push.evicted_seq)},
             queued ? kFlight : 0);
        Emit(control, DiagEventId::CompositionResetLink, level,
             {ended.generation, DiagCode(result.push.seq), owner, ended.pid, result.wait,
              result.error, id},
             kFlight);
        unsigned erased = 0;
        {
            std::lock_guard<std::mutex> lock(g_bridge_mutex);
            for (auto it = g_sessions.begin(); it != g_sessions.end();) {
                if (it->second.generation == ended.generation) {
                    it = g_sessions.erase(it);
                    ++erased;
                } else {
                    ++it;
                }
            }
        }
        if (erased) {
            Emit(control, DiagEventId::BridgeSessionReset, DiagLevel::Info,
                 {ended.generation, DiagCode(BridgeResetReason::CompositionEnded), erased},
                 kFlight);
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
        std::all_of(g_client_hooks.begin(), g_client_hooks.end(),
                    [](const ImportHook& hook) { return *hook.slot == hook.replacement; })) {
        return;
    }
    const bool previously_installed = g_client_installed;
    g_client_installed = false;
    if (!core_mod) {
        NoteInterface(0, 0, 0, ClientInterfaceStage::MissingModule, 0, 0, 0, previously_installed);
        return;
    }
    auto hooks = g_client_hooks;
    // DLL detach runs under the loader lock. Resolve exports outside our install lock.
    lock.unlock();
    HMODULE rpc_mod = GetModuleHandleW(L"doubaoime-rpc-new.dll");
    if (!rpc_mod) {
        NoteInterface(core::ClientModuleMask::kCore, 0, 0, ClientInterfaceStage::MissingModule, 0,
                      0, GetLastError(), previously_installed);
        return;
    }
    const bool all_present = FindKeyImports(core_mod, rpc_mod, hooks);
    unsigned present = 0;
    for (unsigned i = 0; i < hooks.size(); ++i) {
        if (hooks[i].slot && hooks[i].original) {
            present |= kImportBits[i];
        }
    }
    if (!all_present) {
        NoteInterface(core::ClientModuleMask::kAll, present, 0, ClientInterfaceStage::MissingImport,
                      0, 0, 0, previously_installed);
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

    for (std::size_t i = 0; i < g_client_hooks.size(); ++i) {
        g_detach_imports[i].original.store(g_client_hooks[i].original, std::memory_order_relaxed);
        g_detach_imports[i].replacement.store(g_client_hooks[i].replacement,
                                              std::memory_order_relaxed);
        g_detach_imports[i].slot.store(g_client_hooks[i].slot, std::memory_order_release);
    }
    g_detach_identity.store(g_hooked_core_identity, std::memory_order_relaxed);
    g_detach_core.store(core_mod, std::memory_order_release);

    std::array<bool, 4> changed{};
    unsigned patched = 0;
    for (std::size_t i = 0; i < g_client_hooks.size(); ++i) {
        const auto& hook = g_client_hooks[i];
        auto stage = ClientInterfaceStage::ImportReplaced;
        DWORD error = ERROR_SUCCESS;
        changed[i] = ReplaceImport(hook, hook.original, hook.replacement, &stage, &error);
        if (!changed[i] && *hook.slot != hook.replacement) {
            const auto failed = static_cast<unsigned>(i);
            unsigned rollback = 0;
            while (i != 0) {
                const auto& prev = g_client_hooks[--i];
                if (changed[i] && ReplaceImport(prev, prev.replacement, prev.original)) {
                    rollback |= kImportBits[i];
                }
            }
            NoteInterface(core::ClientModuleMask::kAll, present, patched, stage, failed, rollback,
                          error, previously_installed);
            return;
        }
        patched |= kImportBits[i];
        if (stage == ClientInterfaceStage::RestoreProtect) {
            NoteInterface(core::ClientModuleMask::kAll, present, patched, stage,
                          static_cast<unsigned>(i), 0, error, previously_installed);
        }
    }
    g_client_installed = true;
    NoteInterface(core::ClientModuleMask::kAll, present, patched, ClientInterfaceStage::Installed,
                  0, 0, 0, false);
}

void UninstallClientHook() {
    common::DiagLastErrorGuard guard;
    const auto expected = g_detach_core.load(std::memory_order_acquire);
    if (!expected) {
        return;
    }
    const auto module = GetModuleHandleW(L"tsf-oime-core.dll");
    const bool same =
        module && module == expected &&
        CoreImageIdentity(module) == g_detach_identity.load(std::memory_order_relaxed);
    unsigned restored = 0;
    if (same) {
        for (unsigned i = 0; i < g_detach_imports.size(); ++i) {
            const auto slot = g_detach_imports[i].slot.load(std::memory_order_acquire);
            if (!slot) {
                continue;
            }
            const auto original = g_detach_imports[i].original.load(std::memory_order_relaxed);
            const auto replacement =
                g_detach_imports[i].replacement.load(std::memory_order_relaxed);
            const ImportHook hook{nullptr, replacement, original, slot};
            if (ReplaceImport(hook, hook.replacement, original)) {
                restored |= kImportBits[i];
            }
        }
    }
    common::BufferDiagEvent(core::DiagRole::Client, DiagEventId::ClientUninstall, DiagLevel::Info,
                            {same, restored, core::ClientImportMask::kAll & ~restored,
                             DiagCode(ClientUninstallSource::DllDetach), GetCurrentProcessId()});
}

}  // namespace doubao_table::client

#endif
