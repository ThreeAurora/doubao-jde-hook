#include "loader/keyboard.h"

#ifdef _WIN64
#include "common/win_util.h"

#include <imm.h>

#include <cstdint>
#include <cstring>

namespace doubao_table::loader {
namespace {

KeyboardProcessor* g_active_processor = nullptr;

std::uint64_t HwndId(HWND window) {
    return static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(window));
}

void SendVirtualKey(WORD key, bool up) {
    INPUT input{};
    input.type = INPUT_KEYBOARD;
    input.ki.wVk = key;
    input.ki.dwFlags = up ? KEYEVENTF_KEYUP : 0;
    SendInput(1, &input, sizeof(input));
}

void SendUnicodeUtf8(const std::string& text) {
    const std::wstring wide = common::Utf8ToWide(text);
    for (const wchar_t ch : wide) {
        INPUT input{};
        input.type = INPUT_KEYBOARD;
        input.ki.wScan = ch;
        input.ki.dwFlags = KEYEVENTF_UNICODE;
        SendInput(1, &input, sizeof(input));
        input.ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
        SendInput(1, &input, sizeof(input));
    }
}

HWND FocusedControl() {
    GUITHREADINFO info{};
    info.cbSize = sizeof(info);
    const HWND fg = GetForegroundWindow();
    const DWORD thread = fg ? GetWindowThreadProcessId(fg, nullptr) : 0;
    if (thread && GetGUIThreadInfo(thread, &info) && info.hwndFocus) {
        return info.hwndFocus;
    }
    return fg;
}

// Preserve v6.1's multi-layered Chinese input detection:
// only an explicit IME_CMODE_NATIVE bit proves Chinese; its absence on TSF /
// Chromium / Electron / QQ hosts is inconclusive and falls back to HKL.
// When everything is inconclusive, assume Chinese so we never drop raw keys.
bool ProbeChineseInputNow(HWND window) {
    HIMC context = ImmGetContext(window);
    if (context) {
        DWORD conversion = 0;
        DWORD sentence = 0;
        const BOOL queried = ImmGetConversionStatus(context, &conversion, &sentence);
        ImmReleaseContext(window, context);
        if (queried && (conversion & IME_CMODE_NATIVE) != 0) {
            return true;
        }
    }
    const HWND ime_window = ImmGetDefaultIMEWnd(window);
    if (ime_window) {
        DWORD_PTR conversion = 0;
        const LRESULT res = SendMessageTimeoutW(ime_window, WM_IME_CONTROL, 0x0001, 0,
                                                SMTO_ABORTIFHUNG, 40, &conversion);
        if (res != 0 && (conversion & IME_CMODE_NATIVE) != 0) {
            return true;
        }
    }
    const DWORD thread = GetWindowThreadProcessId(window, nullptr);
    const HKL layout = thread ? GetKeyboardLayout(thread) : nullptr;
    const WORD language = layout ? PRIMARYLANGID(LOWORD(layout)) : 0;
    if (language == 0x04) {
        return true;
    }
    if (language == 0x09 || language == 0x11 || language == 0x12 || language == 0x13) {
        return false;
    }
    return true;
}

}  // namespace

KeyboardProcessor::KeyboardProcessor(const core::Scheme& scheme,
                                     const std::filesystem::path& table_path,
                                     ipc::ControlOwner* control, ServiceManager* service,
                                     common::FileLogger* logger)
    : scheme_(scheme),
      aliases_(scheme),
      table_path_(table_path),
      control_(control),
      service_(service),
      logger_(logger) {
    code_table_.Load(table_path_);
}

KeyboardProcessor::~KeyboardProcessor() {
    UninstallHook();
}

bool KeyboardProcessor::InstallHook() {
    g_active_processor = this;
    hook_ = SetWindowsHookExW(WH_KEYBOARD_LL, &HookProc, nullptr, 0);
    if (!hook_) {
        g_active_processor = nullptr;
        return false;
    }
    return true;
}

void KeyboardProcessor::UninstallHook() {
    if (hook_) {
        UnhookWindowsHookEx(hook_);
        hook_ = nullptr;
    }
    if (g_active_processor == this) {
        g_active_processor = nullptr;
    }
}

LRESULT CALLBACK KeyboardProcessor::HookProc(int code, WPARAM wparam, LPARAM lparam) {
    if (code >= 0 && g_active_processor) {
        return g_active_processor->ProcessKey(
            code, wparam, reinterpret_cast<const KBDLLHOOKSTRUCT*>(lparam));
    }
    return CallNextHookEx(nullptr, code, wparam, lparam);
}

void KeyboardProcessor::PublishRaw(bool bump_generation) {
    if (!control_) {
        return;
    }
    const std::string keys = raw_buffer_.ActiveKeys();
    if (bump_generation || keys.empty()) {
        control_->BumpCompositionGeneration();
    }
    const LONG seq = control_->PublishRawKeys(keys);
    raw_buffer_.SetActiveSequence(seq);
}

void KeyboardProcessor::ConsumePendingExternalReset() {
    if (!control_) {
        return;
    }
    const LONG reset_seq = control_->ExternalResetSeq();
    if (reset_seq <= raw_buffer_.ConsumedResetSeq()) {
        return;
    }
    core::ExternalResetEvent ev;
    ev.seq = reset_seq;
    ev.pid = control_->ExternalResetPid();
    ev.window_id = static_cast<std::uint64_t>(control_->ExternalResetHwnd());
    const core::ResetOutcome outcome = raw_buffer_.ConsumeExternalReset(ev);
    if (outcome == core::ResetOutcome::ClearedActive) {
        selection_pending_ = false;
        alias_down_active_ = false;
        alias_down_physical_ = 0;
        alias_down_mapped_ = 0;
        PublishRaw(true);
        if (logger_) {
            logger_->Log("keyboard", "cleared active via external reset seq=%ld pid=%u", ev.seq,
                         ev.pid);
        }
    } else if (logger_ && outcome != core::ResetOutcome::IgnoredDuplicate) {
        logger_->Log("keyboard", "handled non-active external reset outcome=%d seq=%ld pid=%u",
                     static_cast<int>(outcome), ev.seq, ev.pid);
    }
}

bool KeyboardProcessor::IsChineseInputActive(HWND window) {
    const ULONGLONG now = GetTickCount64();
    const bool dirty = ime_state_dirty_.exchange(false, std::memory_order_acq_rel);
    if (!dirty && window == ime_cache_window_ && now - ime_cache_tick_ < 80) {
        return ime_cache_value_;
    }
    const bool chinese = ProbeChineseInputNow(window);
    ime_cache_window_ = window;
    ime_cache_tick_ = GetTickCount64();
    ime_cache_value_ = chinese;
    return chinese;
}

bool KeyboardProcessor::DoubaoVerifiedRaw() {
    if (!control_ || raw_buffer_.ActiveLength() == 0) {
        return false;
    }
    const LONG seq = control_->CandidateReadySeq();
    if (seq != candidate_seen_seq_) {
        candidate_seen_seq_ = seq;
        candidate_seen_tick_ = GetTickCount64();
    }
    return candidate_seen_seq_ >= raw_buffer_.ActiveSequence() &&
           control_->CandidateReadyCode() == raw_buffer_.ActiveKeys() &&
           (GetTickCount64() - candidate_seen_tick_ <= 1500);
}

bool KeyboardProcessor::TryScheduleDirectSimpleSelection(WORD key) {
    const std::size_t len = raw_buffer_.ActiveLength();
    if (!scheme_.direct_short_code_select || !async_window_ || len == 0 ||
        len > scheme_.short_code_max_len) {
        return false;
    }
    code_table_.ReloadIfChanged(table_path_);
    if (!code_table_.loaded()) {
        return false;
    }
    const std::string code = raw_buffer_.ActiveKeys();
    const auto matches =
        code_table_.Matches(code, 3, aliases_, scheme_.alias_exclude_abbreviated);
    const std::size_t index = (key == VK_OEM_1) ? 1 : 2;
    if (matches.size() <= index) {
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(async_mutex_);
        pending_commit_text_ = matches[index];
    }
    raw_buffer_.ClearActive();
    PublishRaw(true);
    suppress_selection_up_ = key;
    pending_selection_key_ = 0;
    PostMessageW(async_window_, kMsgDirectCommit, 0, 0);
    if (logger_) {
        logger_->Log("keyboard", "direct selection code=%s idx=%zu", code.c_str(), index);
    }
    return true;
}

void KeyboardProcessor::ScheduleFlushAsLiteral() {
    const std::string text = raw_buffer_.ActiveKeys();
    raw_buffer_.ClearActive();
    PublishRaw(true);
    if (!text.empty() && async_window_) {
        {
            std::lock_guard<std::mutex> lock(async_mutex_);
            pending_flush_text_ = text;
        }
        PostMessageW(async_window_, kMsgFlushLiteral, 0, 0);
    }
}

void KeyboardProcessor::HandleAsyncDirectCommit() {
    std::string text;
    {
        std::lock_guard<std::mutex> lock(async_mutex_);
        text = std::move(pending_commit_text_);
        pending_commit_text_.clear();
    }
    if (text.empty()) {
        return;
    }
    injecting_key_ = true;
    SendVirtualKey(VK_ESCAPE, false);
    SendVirtualKey(VK_ESCAPE, true);
    Sleep(15);
    SendUnicodeUtf8(text);
    injecting_key_ = false;
}

void KeyboardProcessor::HandleAsyncFlushLiteral() {
    std::string text;
    {
        std::lock_guard<std::mutex> lock(async_mutex_);
        text = std::move(pending_flush_text_);
        pending_flush_text_.clear();
    }
    if (text.empty()) {
        return;
    }
    injecting_key_ = true;
    SendVirtualKey(VK_ESCAPE, false);
    SendVirtualKey(VK_ESCAPE, true);
    injecting_key_ = false;
    Sleep(15);
    const HWND target = FocusedControl();
    if (target) {
        for (const char ch : text) {
            SendMessageW(target, WM_CHAR, static_cast<WPARAM>(ch), 0);
        }
    }
}

void KeyboardProcessor::HandleAsyncSelection() {
    const WORD key = pending_selection_key_;
    pending_selection_key_ = 0;
    if (key) {
        injecting_key_ = true;
        SendVirtualKey(key, false);
        Sleep(15);
        SendVirtualKey(key, true);
        injecting_key_ = false;
    }
}

void KeyboardProcessor::HandleAsyncPage() {
    const WORD key = pending_page_key_;
    pending_page_key_ = 0;
    if (key) {
        injecting_key_ = true;
        SendVirtualKey(key, false);
        Sleep(15);
        SendVirtualKey(key, true);
        injecting_key_ = false;
    }
}

LRESULT KeyboardProcessor::ProcessKey(int code, WPARAM type, const KBDLLHOOKSTRUCT* event) {
    const HWND foreground = GetForegroundWindow();
    if (foreground != raw_foreground_) {
        raw_foreground_ = foreground;
        if (service_) {
            service_->EnsureClientHookForForeground();
        }
        alias_down_active_ = false;
        alias_down_physical_ = 0;
        alias_down_mapped_ = 0;
        DWORD fg_pid = 0;
        GetWindowThreadProcessId(foreground, &fg_pid);
        raw_buffer_.SetForeground(HwndId(foreground), fg_pid);
        if (control_) {
            control_->SetForegroundPid(fg_pid);
        }
        PublishRaw(true);
    }

    // Consume any mouse-selection / click-away / same-HWND external composition
    // end reported by the Client Hook BEFORE reading or appending raw keys.
    ConsumePendingExternalReset();

    const bool down = (type == WM_KEYDOWN || type == WM_SYSKEYDOWN);
    const bool up = (type == WM_KEYUP || type == WM_SYSKEYUP);

    if (injecting_key_) {
        return CallNextHookEx(nullptr, code, type, reinterpret_cast<LPARAM>(event));
    }

    // Invalidate IME language cache on keys that can toggle Chinese/English.
    if (up && (event->vkCode == VK_SHIFT || event->vkCode == VK_LSHIFT ||
               event->vkCode == VK_RSHIFT || event->vkCode == VK_CONTROL ||
               event->vkCode == VK_LCONTROL || event->vkCode == VK_RCONTROL ||
               event->vkCode == VK_SPACE || event->vkCode == VK_CAPITAL)) {
        ime_state_dirty_.store(true, std::memory_order_release);
    }

    const bool letter = (event->vkCode >= 'A' && event->vkCode <= 'Z');
    const bool modifier = (GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0 ||
                          (GetAsyncKeyState(VK_MENU) & 0x8000) != 0 ||
                          (GetAsyncKeyState(VK_LWIN) & 0x8000) != 0 ||
                          (GetAsyncKeyState(VK_RWIN) & 0x8000) != 0;
    const bool shift = (GetAsyncKeyState(VK_SHIFT) & 0x8000) != 0;
    const bool caps = (GetKeyState(VK_CAPITAL) & 1) != 0;

    const bool state_matters =
        raw_buffer_.ActiveLength() != 0 || (letter && down && !modifier && !shift && !caps);
    const bool chinese_input = state_matters ? IsChineseInputActive(foreground) : ime_cache_value_;
    const bool active_composition = control_ && control_->CompositionActive();

    if (!chinese_input) {
        alias_down_active_ = false;
        alias_down_physical_ = 0;
        alias_down_mapped_ = 0;
        selection_pending_ = false;
        uppercase_suppressed_ = false;
        if (raw_buffer_.ClearActive()) {
            PublishRaw(true);
        }
        return CallNextHookEx(nullptr, code, type, reinterpret_cast<LPARAM>(event));
    }

    const bool modifier_key =
        event->vkCode == VK_SHIFT || event->vkCode == VK_LSHIFT || event->vkCode == VK_RSHIFT ||
        event->vkCode == VK_CONTROL || event->vkCode == VK_LCONTROL ||
        event->vkCode == VK_RCONTROL || event->vkCode == VK_MENU ||
        event->vkCode == VK_LMENU || event->vkCode == VK_RMENU || event->vkCode == VK_CAPITAL;
    if (modifier_key && alias_down_active_) {
        injecting_key_ = true;
        SendVirtualKey(alias_down_mapped_, true);
        injecting_key_ = false;
        alias_down_active_ = false;
        alias_down_physical_ = 0;
        alias_down_mapped_ = 0;
    }

    const bool shift_key =
        event->vkCode == VK_SHIFT || event->vkCode == VK_LSHIFT || event->vkCode == VK_RSHIFT;
    if (down && event->vkCode == VK_CAPITAL) {
        uppercase_suppressed_ = true;
        if (raw_buffer_.ClearActive()) {
            PublishRaw(true);
        }
    }
    if (down && shift_key && raw_buffer_.ActiveLength() != 0) {
        if (active_composition) {
            ScheduleFlushAsLiteral();
        } else {
            raw_buffer_.ClearActive();
            PublishRaw(true);
        }
    }

    if (alias_down_active_ && event->vkCode == alias_down_physical_) {
        if (up) {
            injecting_key_ = true;
            SendVirtualKey(alias_down_mapped_, true);
            injecting_key_ = false;
            alias_down_active_ = false;
            alias_down_physical_ = 0;
            alias_down_mapped_ = 0;
            return 1;
        }
        if (down) {
            injecting_key_ = true;
            SendVirtualKey(alias_down_mapped_, false);
            injecting_key_ = false;
            return 1;
        }
    }

    // Short-code ;/' direct selection.
    if (scheme_.enable_semicolon_apostrophe && down && raw_buffer_.ActiveLength() != 0 &&
        !modifier && !shift && (event->vkCode == VK_OEM_1 || event->vkCode == VK_OEM_7) &&
        TryScheduleDirectSimpleSelection(static_cast<WORD>(event->vkCode))) {
        return 1;
    }

    const bool native_selection = service_ && service_->NativeSelectionSupported();
    if (scheme_.enable_semicolon_apostrophe && native_selection && down &&
        raw_buffer_.ActiveLength() != 0 && !modifier && !shift &&
        (event->vkCode == VK_OEM_1 || event->vkCode == VK_OEM_7)) {
        selection_pending_ = true;
    }

    if (up && suppress_selection_up_ == event->vkCode) {
        suppress_selection_up_ = 0;
        if (pending_selection_key_ && async_window_) {
            PostMessageW(async_window_, kMsgSelectionKey, 0, 0);
        }
        return 1;
    }
    if (up && suppress_page_up_ == event->vkCode) {
        suppress_page_up_ = 0;
        return 1;
    }

    // Tab page-down while composing -> async '='.
    if (scheme_.tab_page_down && down && event->vkCode == VK_TAB && !modifier && !shift &&
        raw_buffer_.ActiveLength() != 0) {
        pending_page_key_ = VK_OEM_PLUS;
        suppress_page_up_ = VK_TAB;
        if (async_window_ && PostMessageW(async_window_, kMsgPageKey, 0, 0)) {
            return 1;
        }
        pending_page_key_ = 0;
        suppress_page_up_ = 0;
    }

    // Legacy v1.0.0.23 ;/' -> '2'/'3' selection intercept.
    if (scheme_.enable_semicolon_apostrophe && !native_selection && down &&
        raw_buffer_.ActiveLength() != 0 && !modifier && !shift &&
        (event->vkCode == VK_OEM_1 || event->vkCode == VK_OEM_7)) {
        if (suppress_selection_up_ == event->vkCode) {
            return 1;
        }
        pending_selection_key_ = (event->vkCode == VK_OEM_1) ? '2' : '3';
        suppress_selection_up_ = static_cast<WORD>(event->vkCode);
        raw_buffer_.ClearActive();
        PublishRaw(true);
        selection_pending_ = true;
        return 1;
    }

    bool changed = false;
    bool bump_gen = false;
    const bool commit_down = down && (event->vkCode == VK_SPACE || event->vkCode == VK_RETURN ||
                                      (event->vkCode >= '1' && event->vkCode <= '9'));
    if (commit_down && raw_buffer_.ActiveLength() != 0) {
        raw_buffer_.ClearActive();
        changed = true;
        bump_gen = true;
        selection_pending_ = false;
        uppercase_suppressed_ = false;
    } else if (down && letter && !modifier && (shift || caps)) {
        uppercase_suppressed_ = true;
        if (raw_buffer_.ClearActive()) {
            changed = true;
            bump_gen = true;
        }
    } else if (down && letter && !modifier && !uppercase_suppressed_) {
        if (selection_pending_) {
            selection_pending_ = false;
            raw_buffer_.ClearActive();
            bump_gen = true;
        }

        // Bounded short poll (max 25ms) for 4-code native candidate cache before 5th aux key.
        if (scheme_.aux_enabled && raw_buffer_.ActiveLength() == scheme_.aux_base_len && control_) {
            const std::string base_code = raw_buffer_.ActiveKeys();
            const std::string cache_code = aliases_.MapFullCode(base_code);
            for (int attempt = 0; attempt < 5; ++attempt) {
                if (control_->CacheReadySeq() >= raw_buffer_.ActiveSequence() &&
                    control_->CacheCode() == cache_code) {
                    break;
                }
                Sleep(5);
            }
        }

        if (raw_buffer_.ActiveLength() < core::RawBufferManager::kMaxKeys) {
            const char input = static_cast<char>(event->vkCode - 'A' + 'a');
            char mapped = input;

            // Remap alias keystrokes synchronously only in Doubao Shuangpin mode
            // to preserve physical key ordering.
            const bool bridge_active = control_ && control_->FullPinyinBridge();
            const std::size_t current_len = raw_buffer_.ActiveLength();
            const std::size_t next_length = current_len + 1;
            if (!bridge_active && scheme_.alias_remap_input_keys && !aliases_.empty() &&
                next_length <= aliases_.max_len() && (next_length % 2) == 0 && current_len != 0) {
                const char candidate = aliases_.MapPairSecond(raw_buffer_.ActiveBack(), input);
                if (candidate != input && (active_composition || DoubaoVerifiedRaw())) {
                    mapped = candidate;
                }
            }

            raw_buffer_.AppendLetter(input);
            changed = true;

            if (mapped != input) {
                alias_down_physical_ = static_cast<WORD>(event->vkCode);
                alias_down_mapped_ = static_cast<WORD>(mapped - 'a' + 'A');
                alias_down_active_ = true;
                injecting_key_ = true;
                SendVirtualKey(alias_down_mapped_, false);
                injecting_key_ = false;
                PublishRaw(bump_gen);
                return 1;
            }
        }
    } else if (down && event->vkCode == VK_BACK && raw_buffer_.Backspace()) {
        changed = true;
        uppercase_suppressed_ = false;
    } else if (down && event->vkCode == VK_ESCAPE) {
        uppercase_suppressed_ = false;
        selection_pending_ = false;
        if (raw_buffer_.ClearActive()) {
            changed = true;
            bump_gen = true;
        }
    } else if (up && !letter && event->vkCode != VK_BACK && raw_buffer_.ActiveLength() != 0) {
        const bool navigation =
            event->vkCode == VK_TAB || event->vkCode == VK_CAPITAL ||
            event->vkCode == VK_NUMLOCK || event->vkCode == VK_SCROLL ||
            event->vkCode == VK_LEFT || event->vkCode == VK_RIGHT || event->vkCode == VK_UP ||
            event->vkCode == VK_DOWN || event->vkCode == VK_PRIOR || event->vkCode == VK_NEXT ||
            event->vkCode == VK_HOME || event->vkCode == VK_END || event->vkCode == VK_OEM_PLUS;
        const bool bare_modifier =
            event->vkCode == VK_CONTROL || event->vkCode == VK_MENU ||
            event->vkCode == VK_LWIN || event->vkCode == VK_RWIN ||
            event->vkCode == VK_LCONTROL || event->vkCode == VK_RCONTROL ||
            event->vkCode == VK_LMENU || event->vkCode == VK_RMENU ||
            event->vkCode == VK_SHIFT || event->vkCode == VK_LSHIFT ||
            event->vkCode == VK_RSHIFT;
        const bool commit_key =
            event->vkCode == VK_SPACE || event->vkCode == VK_RETURN ||
            (event->vkCode >= '1' && event->vkCode <= '9') ||
            event->vkCode == VK_OEM_1 || event->vkCode == VK_OEM_7;
        if (!navigation && !bare_modifier && !commit_key) {
            raw_buffer_.ClearActive();
            changed = true;
            bump_gen = true;
        }
    }

    if (changed) {
        PublishRaw(bump_gen);
    }
    return CallNextHookEx(nullptr, code, type, reinterpret_cast<LPARAM>(event));
}

}  // namespace doubao_table::loader
#endif
