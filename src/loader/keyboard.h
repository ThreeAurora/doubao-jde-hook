#pragma once

#ifdef _WIN64
#include "common/log.h"
#include "core/alias_rule.h"
#include "core/code_table.h"
#include "core/scheme.h"
#include "ipc/control_block.h"
#include "loader/injector.h"

#include <windows.h>

#include <atomic>
#include <cstddef>
#include <filesystem>
#include <mutex>
#include <string>

namespace doubao_table::loader {

// Async window messages posted from WH_KEYBOARD_LL to the tray message loop so
// multi-step SendInput/Sleep sequences (direct commit, literal flush, tab page,
// legacy selection) run off the LL hook. Note: single-key alias remapping in
// Doubao Shuangpin mode intentionally stays synchronous to preserve key order.
inline constexpr UINT kMsgTrayCallback = WM_APP + 1;
inline constexpr UINT kMsgSelectionKey = WM_APP + 2;
inline constexpr UINT kMsgPageKey = WM_APP + 3;
inline constexpr UINT kMsgDirectCommit = WM_APP + 4;
inline constexpr UINT kMsgFlushLiteral = WM_APP + 5;

// Rime Processor-inspired keyboard state machine.
class KeyboardProcessor {
public:
    KeyboardProcessor(const core::Scheme& scheme, const std::filesystem::path& table_path,
                      ipc::ControlOwner* control, ServiceManager* service,
                      common::FileLogger* logger);
    ~KeyboardProcessor();

    void SetAsyncWindow(HWND window) { async_window_ = window; }
    bool InstallHook();
    void UninstallHook();

    // Executed on the tray message loop (outside WH_KEYBOARD_LL).
    void HandleAsyncSelection();
    void HandleAsyncPage();
    void HandleAsyncDirectCommit();
    void HandleAsyncFlushLiteral();

private:
    struct RawWindowState {
        HWND window = nullptr;
        char keys[64]{};
        std::size_t length = 0;
        LONG sequence = 0;
    };

    static LRESULT CALLBACK HookProc(int code, WPARAM wparam, LPARAM lparam);
    LRESULT ProcessKey(int code, WPARAM type, const KBDLLHOOKSTRUCT* event);

    RawWindowState* StateFor(HWND window);
    void PublishRaw(RawWindowState& state);
    bool IsChineseInputActive(HWND window);
    bool DoubaoVerifiedRaw(const RawWindowState& state);
    bool TryScheduleDirectSimpleSelection(RawWindowState& state, WORD key);
    void ScheduleFlushAsLiteral(RawWindowState& state);

    core::Scheme scheme_;
    core::AliasEngine aliases_;
    core::CodeTable code_table_;
    std::filesystem::path table_path_;
    ipc::ControlOwner* control_ = nullptr;
    ServiceManager* service_ = nullptr;
    common::FileLogger* logger_ = nullptr;

    HWND async_window_ = nullptr;
    HHOOK hook_ = nullptr;

    RawWindowState raw_windows_[64]{};
    std::size_t raw_window_count_ = 0;
    HWND raw_foreground_ = nullptr;

    WORD pending_selection_key_ = 0;
    WORD suppress_selection_up_ = 0;
    WORD pending_page_key_ = 0;
    WORD suppress_page_up_ = 0;
    bool selection_pending_ = false;
    bool uppercase_suppressed_ = false;
    bool injecting_key_ = false;

    WORD alias_down_physical_ = 0;
    WORD alias_down_mapped_ = 0;
    bool alias_down_active_ = false;

    LONG candidate_seen_seq_ = 0;
    ULONGLONG candidate_seen_tick_ = 0;

    std::atomic<bool> ime_state_dirty_{true};
    HWND ime_cache_window_ = nullptr;
    ULONGLONG ime_cache_tick_ = 0;
    bool ime_cache_value_ = true;

    std::mutex async_mutex_;
    std::string pending_commit_text_;
    std::string pending_flush_text_;
};

}  // namespace doubao_table::loader
#endif
