#pragma once

#ifdef _WIN64
#include "common/log.h"
#include "core/alias_rule.h"
#include "core/code_table.h"
#include "core/key_state.h"
#include "core/scheme.h"
#include "ipc/control_block.h"
#include "loader/injector.h"

#include <windows.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <filesystem>
#include <memory>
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
inline constexpr UINT kMsgForegroundChanged = WM_APP + 6;
inline constexpr UINT kMsgProbeIme = WM_APP + 7;

// Rime Processor-inspired keyboard state machine.
class KeyboardProcessor {
public:
    KeyboardProcessor(const core::Scheme& scheme, const std::filesystem::path& table_path,
                      ipc::ControlOwner* control, ServiceManager* service);
    ~KeyboardProcessor();

    bool InstallHook(HWND async_window, DWORD& error);
    void UninstallHook();

    // Executed on the tray message loop.
    void RefreshCodeTable();
    void RefreshImeState(WPARAM request, HWND foreground);
    bool SetBridgeMode(bool enabled);
    void HandleAsyncKey(WORD key, HWND foreground);
    void HandleAsyncDirectCommit(HWND foreground, LPARAM payload);
    void HandleAsyncFlushLiteral(HWND foreground, LPARAM payload);
    void DiscardPendingActions();

private:
    static DWORD WINAPI HookThreadProc(LPVOID param);
    static LRESULT CALLBACK HookProc(int code, WPARAM wparam, LPARAM lparam);
    LRESULT ProcessKey(int code, WPARAM type, const KBDLLHOOKSTRUCT* event);

    void ReportSlowCallback(std::uint64_t callback, std::uint64_t start, std::uint64_t local_end,
                            std::uint64_t end, bool forwarded);
    void HandleForegroundChange(HWND foreground, DWORD pid, DWORD tid);
    void UpdateScenario(HWND foreground, DWORD pid);
    void ReportImeMode(bool previous, std::uint64_t layout, unsigned source);
    bool ProcessKeyLocal(WPARAM type, const KBDLLHOOKSTRUCT& event, core::RawReason& reason);
    bool PostAction(UINT message, WPARAM wparam, LPARAM lparam, core::AsyncActionKind action,
                    HWND foreground);
    void PublishRaw(core::RawReason reason, core::RawOperation operation, std::size_t before);
    void NoteRaw(core::RawOperation operation, core::RawReason reason, std::size_t before,
                 std::size_t after, bool published);
    void NoteDecision(core::RawReason reason, core::RawKey key, bool down, bool swallowed);
    unsigned KeyStateBits() const;
    std::uint64_t WindowToken(std::uint64_t window) const;
    bool ConsumePendingExternalReset();
    void UpdateImeState(bool foreground_changed, bool refresh);
    void ReleaseAliasKey();
    bool DoubaoVerifiedRaw();
    bool TryScheduleDirectSimpleSelection(WORD key);
    bool TryScheduleSpaceCommit(HWND foreground);
    void ScheduleFlushAsLiteral(std::string text);

    core::Scheme scheme_;
    core::AliasEngine aliases_;
    std::mutex table_mutex_;
    std::unique_ptr<const core::CodeTable> code_table_;

    core::RawBufferManager raw_buffer_;
    core::RawKeyState key_state_;
    std::filesystem::path table_path_;
    ipc::ControlOwner* control_ = nullptr;
    ServiceManager* service_ = nullptr;
    std::size_t published_length_ = 0;
    std::uint64_t last_slow_warn_ms_ = 0;
    std::uint64_t last_slow_error_ms_ = 0;

    HWND async_window_ = nullptr;
    HANDLE hook_thread_ = nullptr;
    DWORD hook_thread_id_ = 0;
    HANDLE hook_ready_ = nullptr;
    DWORD hook_start_error_ = ERROR_SUCCESS;
    std::atomic<bool> stop_requested_{false};

    HWND raw_foreground_ = nullptr;
    DWORD foreground_tid_ = 0;
    std::int32_t reset_ring_cursor_ = 0;

    struct SelectionKey {
        bool intercepted = false;
        WORD replacement = 0;
        HWND foreground = nullptr;
    };
    std::array<SelectionKey, 2> selection_keys_{};
    bool suppress_tab_up_ = false;
    bool suppress_space_up_ = false;

    // A punctuation key-up must only clear a raw composition that already
    // existed when that same key went down. Otherwise a period still held
    // from the previous sentence can wipe the first letter of the next code.
    std::array<std::int32_t, 256> punctuation_down_seq_{};
    std::array<bool, 256> punctuation_down_seen_{};

    WORD alias_down_physical_ = 0;
    WORD alias_down_mapped_ = 0;

    LONG candidate_seen_seq_ = 0;
    bool candidate_read_busy_ = false;
    ULONGLONG candidate_seen_tick_ = 0;

    HKL ime_layout_ = nullptr;
    WPARAM ime_probe_request_ = 0;
    ULONGLONG ime_probe_tick_ = 0;
    bool ime_probe_pending_ = false;
    bool chinese_input_ = true;

    // 前台是否文本输入场景。全屏图形界面为 false 时整个处理器纯透传：
    // 不记录组码、不改键、不拦 Tab、不探测 IME。
    bool input_scenario_ = true;
    bool scenario_initialized_ = false;
    ULONGLONG scenario_tick_ = 0;

    // 上一枚被钩子看到的按键时刻（毫秒）。用来量「两键之间隔了多久」：
    // 打字时出现几秒的间隔，就说明那一串键根本没进钩子。
    ULONGLONG last_ll_key_tick_ = 0;
};

}  // namespace doubao_table::loader
#endif
