#include "loader/keyboard.h"

#ifdef _WIN64
#include "common/foreground_scenario.h"
#include "common/win_util.h"

#include <imm.h>

#include <cstdint>
#include <string_view>
#include <utility>

namespace doubao_table::loader {
namespace {

constexpr ULONG_PTR kSyntheticKeyTag = 0x4442484B45595638ULL;  // DBHKEYV8
constexpr UINT kMsgImeResult = WM_APP + 9;
constexpr UINT kMsgSetBridgeMode = WM_APP + 10;

using common::DiagCode;
using common::EmitDiagEvent;
using core::AsyncActionKind;
using core::DiagEventId;
using core::DiagLevel;
using core::ImeConversionResult;
using core::ImeProbeSource;
using core::IpcReadSlot;
using core::LlLifecycleOp;
using core::RawOperation;
using core::RawReason;
using core::SelectionRoute;
using core::SyntheticActionKind;
constexpr auto kFlight = core::kDiagFlagFlightOnly;
constexpr std::uint64_t kSlowCallbackWarnUs = 15000;
constexpr std::uint64_t kSlowCallbackErrorUs = 50000;
constexpr std::uint64_t kSlowCallbackSummaryPeriodMs = 1000;

thread_local KeyboardProcessor* g_active_processor = nullptr;

struct DirectCommit {
    std::string text;
};

std::uint64_t HwndId(HWND window) { return reinterpret_cast<std::uintptr_t>(window); }

struct SyntheticResult {
    unsigned requested = 0;
    unsigned sent = 0;
    DWORD error = ERROR_SUCCESS;

    bool Send(INPUT& input) {
        ++requested;
        const UINT result = SendInput(1, &input, sizeof(input));
        sent += result;
        if (!result) {
            error = GetLastError();
        }
        return result != 0;
    }
};

void ReportSynthetic(const ipc::ControlOwner* control, SyntheticActionKind action,
                     const SyntheticResult& result, std::uint64_t start) {
    EmitDiagEvent(control, DiagEventId::SyntheticInput,
                  result.sent == result.requested ? DiagLevel::Info : DiagLevel::Warn,
                  {DiagCode(action), result.requested, result.sent, result.error,
                   common::QpcElapsedUs(start, common::QueryQpcNow(), control->qpc_frequency())},
                  result.sent == result.requested ? kFlight : 0);
}

bool SendVirtualKey(WORD key, bool up, SyntheticResult& result) {
    INPUT input{};
    input.type = INPUT_KEYBOARD;
    input.ki.wVk = key;
    input.ki.dwFlags = up ? KEYEVENTF_KEYUP : 0;
    input.ki.dwExtraInfo = kSyntheticKeyTag;
    return result.Send(input);
}

void SendUnicodeUtf8(const std::string& text, SyntheticResult& result) {
    const std::wstring wide = common::Utf8ToWide(text);
    for (const wchar_t ch : wide) {
        INPUT input{};
        input.type = INPUT_KEYBOARD;
        input.ki.wScan = ch;
        input.ki.dwFlags = KEYEVENTF_UNICODE;
        input.ki.dwExtraInfo = kSyntheticKeyTag;
        result.Send(input);
        input.ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
        result.Send(input);
    }
}

HWND FocusedControl(HWND foreground) {
    GUITHREADINFO info{};
    info.cbSize = sizeof(info);
    const DWORD thread = GetWindowThreadProcessId(foreground, nullptr);
    if (thread && GetGUIThreadInfo(thread, &info) && info.hwndFocus) {
        return info.hwndFocus;
    }
    return foreground;
}

bool ChineseFromLayout(HKL layout) {
    const WORD language = layout ? PRIMARYLANGID(LOWORD(layout)) : 0;
    return language != 0x09 && language != 0x11 && language != 0x12 && language != 0x13;
}

// A positive IMM result can override HKL. Do the cross-thread IME query on
// the tray, where a slow foreground application cannot delay the LL hook.
struct ImeResult {
    bool chinese;
    ImeConversionResult imm;
    bool window;
    ImeConversionResult message;
    DWORD error;
    ImeProbeSource source;
};

ImeConversionResult ClassifyConversion(bool queried, DWORD_PTR conversion) {
    if (!queried) {
        return ImeConversionResult::Failed;
    }
    return (conversion & IME_CMODE_NATIVE) != 0 ? ImeConversionResult::Native
                                                : ImeConversionResult::Alphanumeric;
}

ImeResult ProbeChineseInputNow(HWND window) {
    ImeResult result{};
    HIMC context = ImmGetContext(window);
    if (context) {
        DWORD conversion = 0;
        DWORD sentence = 0;
        const BOOL queried = ImmGetConversionStatus(context, &conversion, &sentence);
        ImmReleaseContext(window, context);
        result.imm = ClassifyConversion(queried != FALSE, conversion);
        if (result.imm == ImeConversionResult::Native) {
            result.chinese = true;
            result.source = ImeProbeSource::Imm;
            return result;
        }
    }
    const HWND ime_window = ImmGetDefaultIMEWnd(window);
    result.window = ime_window != nullptr;
    if (ime_window) {
        DWORD_PTR conversion = 0;
        SetLastError(ERROR_SUCCESS);
        const LRESULT res = SendMessageTimeoutW(ime_window, WM_IME_CONTROL, 0x0001, 0,
                                                SMTO_ABORTIFHUNG, 40, &conversion);
        result.error = res ? ERROR_SUCCESS : GetLastError();
        result.message = ClassifyConversion(res != 0, conversion);
        if (result.message == ImeConversionResult::Native) {
            result.chinese = true;
            result.source = ImeProbeSource::ImeWindow;
            return result;
        }
    }
    const DWORD thread = GetWindowThreadProcessId(window, nullptr);
    result.chinese = ChineseFromLayout(thread ? GetKeyboardLayout(thread) : nullptr);
    result.source = thread ? ImeProbeSource::KeyboardLayout : ImeProbeSource::DefaultLayout;
    return result;
}

core::RawKey ClassifyKey(DWORD key) {
    using core::RawKey;
    if (key >= 'A' && key <= 'Z') {
        return RawKey::Letter;
    }
    if (key >= '0' && key <= '9') {
        return RawKey::Digit;
    }
    switch (key) {
        case VK_SHIFT:
        case VK_LSHIFT:
        case VK_RSHIFT:
            return RawKey::Shift;
        case VK_CAPITAL:
            return RawKey::CapsLock;
        case VK_SPACE:
            return RawKey::Space;
        case VK_RETURN:
            return RawKey::Enter;
        case VK_BACK:
            return RawKey::Backspace;
        case VK_ESCAPE:
            return RawKey::Escape;
        case VK_TAB:
        case VK_NUMLOCK:
        case VK_SCROLL:
        case VK_LEFT:
        case VK_RIGHT:
        case VK_UP:
        case VK_DOWN:
        case VK_PRIOR:
        case VK_NEXT:
        case VK_HOME:
        case VK_END:
        case VK_CONTROL:
        case VK_LCONTROL:
        case VK_RCONTROL:
        case VK_MENU:
        case VK_LMENU:
        case VK_RMENU:
        case VK_LWIN:
        case VK_RWIN:
        case VK_OEM_PLUS:
        case VK_OEM_1:
        case VK_OEM_3:
        case VK_OEM_7:
            return RawKey::Other;
        default:
            return RawKey::Punctuation;
    }
}

}  // namespace

KeyboardProcessor::KeyboardProcessor(const core::Scheme& scheme,
                                     const std::filesystem::path& table_path,
                                     ipc::ControlOwner* control, ServiceManager* service)
    : scheme_(scheme),
      aliases_(scheme),
      code_table_(std::make_unique<core::CodeTable>()),
      raw_buffer_(control ? (control->session_id() & UINT64_C(0x7fffffffffff0000)) | 1 : 1),
      table_path_(table_path),
      control_(control),
      service_(service) {
    RefreshCodeTable();
}

KeyboardProcessor::~KeyboardProcessor() { UninstallHook(); }

bool KeyboardProcessor::InstallHook(HWND async_window, DWORD& error) {
    async_window_ = async_window;
    hook_ready_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (!hook_ready_) {
        error = GetLastError();
        EmitDiagEvent(control_, DiagEventId::LlLifecycle, DiagLevel::Error,
                      {DiagCode(LlLifecycleOp::CreateReadyEvent), false, error});
        return false;
    }
    stop_requested_.store(false, std::memory_order_relaxed);
    hook_thread_ = CreateThread(nullptr, 0, &HookThreadProc, this, 0, &hook_thread_id_);
    if (hook_thread_) {
        WaitForSingleObject(hook_ready_, INFINITE);
        error = hook_start_error_;
    } else {
        error = GetLastError();
    }
    EmitDiagEvent(control_, DiagEventId::LlLifecycle, error ? DiagLevel::Error : DiagLevel::Info,
                  {DiagCode(LlLifecycleOp::Install), !error, error, hook_thread_id_});
    CloseHandle(hook_ready_);
    hook_ready_ = nullptr;
    if (error != ERROR_SUCCESS) {
        UninstallHook();
        return false;
    }
    return true;
}

void KeyboardProcessor::UninstallHook() {
    if (!hook_thread_) {
        return;
    }
    stop_requested_.store(true, std::memory_order_relaxed);
    PostThreadMessageW(hook_thread_id_, WM_QUIT, 0, 0);
    WaitForSingleObject(hook_thread_, INFINITE);
    CloseHandle(hook_thread_);
    hook_thread_ = nullptr;
    hook_thread_id_ = 0;
}

DWORD WINAPI KeyboardProcessor::HookThreadProc(LPVOID param) {
    auto& self = *static_cast<KeyboardProcessor*>(param);
    MSG msg{};
    PeekMessageW(&msg, nullptr, 0, 0, PM_NOREMOVE);  // Create the message queue before signaling.
    self.key_state_ = core::RawKeyState((GetKeyState(VK_CAPITAL) & 1) != 0);
    g_active_processor = &self;
    const HHOOK hook = SetWindowsHookExW(WH_KEYBOARD_LL, &HookProc, GetModuleHandleW(nullptr), 0);
    self.hook_start_error_ = hook ? ERROR_SUCCESS : GetLastError();
    SetEvent(self.hook_ready_);
    if (hook) {
        while (!self.stop_requested_.load(std::memory_order_relaxed) &&
               GetMessageW(&msg, nullptr, 0, 0) > 0) {
            if (msg.message == kMsgImeResult && msg.wParam == self.ime_probe_request_) {
                self.ime_probe_pending_ = false;
                if (msg.lParam >= 0) {
                    const bool next = msg.lParam != 0;
                    const bool previous = self.chinese_input_;
                    self.chinese_input_ = next;
                    self.ReportImeMode(previous, 0, 1);
                }
            } else if (msg.message == kMsgSetBridgeMode && self.control_) {
                self.control_->SetFullPinyinBridge(msg.wParam != 0);
                self.raw_buffer_.BumpGeneration();
                self.PublishRaw(RawReason::BridgeMode, RawOperation::Publish,
                                self.raw_buffer_.ActiveLength());
            }
        }
        self.ReleaseAliasKey();
        const BOOL removed = UnhookWindowsHookEx(hook);
        const DWORD error = removed ? ERROR_SUCCESS : GetLastError();
        EmitDiagEvent(
            self.control_, DiagEventId::LlLifecycle, removed ? DiagLevel::Info : DiagLevel::Warn,
            {DiagCode(LlLifecycleOp::Uninstall), removed != FALSE, error, GetCurrentThreadId()});
    }
    g_active_processor = nullptr;
    return 0;
}

LRESULT CALLBACK KeyboardProcessor::HookProc(int code, WPARAM wparam, LPARAM lparam) {
    if (code == HC_ACTION && g_active_processor) {
        return g_active_processor->ProcessKey(code, wparam,
                                              reinterpret_cast<const KBDLLHOOKSTRUCT*>(lparam));
    }
    return CallNextHookEx(nullptr, code, wparam, lparam);
}

std::uint64_t KeyboardProcessor::WindowToken(std::uint64_t window) const {
    return common::DiagWindowId(window, control_ ? control_->session_id() : 0);
}

void KeyboardProcessor::NoteRaw(RawOperation operation, RawReason reason, std::size_t before,
                                std::size_t after, bool published) {
    EmitDiagEvent(
        control_, DiagEventId::RawChange, DiagLevel::Info,
        {DiagCode(operation), DiagCode(reason), WindowToken(raw_buffer_.ActiveWindow()), before,
         after, raw_buffer_.Generation(), DiagCode(raw_buffer_.ActiveSequence()), published},
        kFlight);
}

void KeyboardProcessor::PublishRaw(RawReason reason, RawOperation operation, std::size_t before) {
    const auto raw = raw_buffer_.ActiveView();
    if (control_) {
        raw_buffer_.SetActiveSequence(
            control_->PublishRawKeys(raw, raw_buffer_.Generation(), raw_buffer_.ActivePid(),
                                     foreground_tid_, raw_buffer_.ActiveWindow()));
    }
    if (operation != RawOperation::Publish) {
        NoteRaw(operation, reason, before, raw.size(), control_ != nullptr);
    }
    NoteRaw(RawOperation::Publish, reason, published_length_, raw.size(), control_ != nullptr);
    published_length_ = raw.size();
    // 组码内容必须留痕：只记长度无法区分 pkq / pkqr，也就无法解释"上屏成了什么"。
    // 码是纯字母，8 字节足够覆盖最长组码。
    std::uint64_t packed = 0;
    for (std::size_t i = 0; i < raw.size() && i < sizeof(packed); ++i) {
        packed |= static_cast<std::uint64_t>(static_cast<unsigned char>(raw[i])) << (i * 8);
    }
    EmitDiagEvent(control_, DiagEventId::RawText, DiagLevel::Info, {raw.size(), packed}, kFlight);
}

void KeyboardProcessor::NoteDecision(RawReason reason, core::RawKey key, bool down,
                                     bool swallowed) {
    EmitDiagEvent(control_, DiagEventId::RawDecision, DiagLevel::Info,
                  {DiagCode(reason), DiagCode(key), down, raw_buffer_.ActiveLength(), swallowed,
                   raw_buffer_.Generation(), DiagCode(raw_buffer_.ActiveSequence())},
                  kFlight);
}

unsigned KeyboardProcessor::KeyStateBits() const {
    namespace bits = core::KeyStateBits;
    return key_state_.StateBits() | (alias_down_mapped_ ? bits::kAliasKeyDown : 0u) |
           (selection_keys_[0].intercepted ? bits::kSemicolonIntercepted : 0u) |
           (selection_keys_[1].intercepted ? bits::kApostropheIntercepted : 0u) |
           (suppress_tab_up_ ? bits::kTabUpSuppressed : 0u);
}

bool KeyboardProcessor::ConsumePendingExternalReset() {
    if (!control_) {
        return false;
    }
    bool cleared_active = false;
    const auto original_len = raw_buffer_.ActiveLength();
    ipc::ResetIpcResult status;
    const auto events = control_->DrainExternalResets(reset_ring_cursor_, status);
    if (events.count || status.wait != WAIT_OBJECT_0) {
        EmitDiagEvent(control_, DiagEventId::ResetDrain,
                      status.wait == WAIT_FAILED ? DiagLevel::Warn : DiagLevel::Info,
                      {status.wait, status.error,
                       common::QpcElapsedUs(0, status.waited_ticks, control_->qpc_frequency()),
                       events.count, DiagCode(reset_ring_cursor_)},
                      kFlight);
    }
    if (status.wait == WAIT_ABANDONED) {
        EmitDiagEvent(control_, DiagEventId::ResetRepair, DiagLevel::Warn,
                      {status.wait, status.count_before, status.count_after, status.head_before,
                       status.head_after});
    }
    for (const auto& ev : events) {
        core::RawResetChange change;
        const auto outcome = raw_buffer_.ConsumeExternalReset(ev, &change);
        cleared_active |= outcome == core::ResetOutcome::ClearedActive;
        EmitDiagEvent(
            control_, DiagEventId::ResetApply, DiagLevel::Info,
            {DiagCode(ev.seq), ev.pid, WindowToken(ev.window_id), ev.generation, DiagCode(outcome),
             raw_buffer_.Generation(), change.length_before, change.length_after},
            kFlight);
        if (change.pending_evicted_seq) {
            EmitDiagEvent(control_, DiagEventId::RawSlotChange, DiagLevel::Warn,
                          {WindowToken(ev.window_id), ev.pid, 0, 0, 0, 0,
                           DiagCode(change.pending_evicted_seq), change.pending_count});
        }
    }
    if (cleared_active) {
        punctuation_down_seen_.fill(false);
        key_state_.ResetSelection();
        ReleaseAliasKey();
        PublishRaw(RawReason::ExternalReset, RawOperation::Clear, original_len);
    }
    return cleared_active;
}

void KeyboardProcessor::ReportImeMode(bool previous, std::uint64_t layout, unsigned source) {
    if (chinese_input_ == previous) {
        return;
    }
    // 输入态是整条链路的总闸：false 时按键一律按英文处理，不记组码、
    // 不请求候选。状态切换必须留痕，否则"掉挂接"无从定位。
    EmitDiagEvent(control_, DiagEventId::ImeModeChange, DiagLevel::Info,
                  {chinese_input_, previous, layout, foreground_tid_,
                   raw_buffer_.ActivePid(), source, input_scenario_,
                   raw_buffer_.ActiveLength()},
                  0);
}

void KeyboardProcessor::UpdateImeState(bool foreground_changed, bool refresh) {
    const bool previous = chinese_input_;
    if (!input_scenario_) {
        // 全屏图形界面不探测输入法：每次探测都是一次跨进程 IME 关联，
        // 会把中文输入法"唤醒"到游戏窗口上，造成光标闪动和 Tab 被吞。
        chinese_input_ = false;
        ime_probe_pending_ = false;
        ReportImeMode(previous, 0, 2);
        return;
    }
    const HKL layout = foreground_tid_ ? GetKeyboardLayout(foreground_tid_) : nullptr;
    if (layout != ime_layout_ || foreground_changed) {
        ime_layout_ = layout;
        chinese_input_ = ChineseFromLayout(layout);
        ime_probe_pending_ = false;
        ++ime_probe_request_;
        refresh = true;
    }
    ReportImeMode(previous, static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(layout)), 0);
    const ULONGLONG now = GetTickCount64();
    if (raw_foreground_ && !ime_probe_pending_ && (refresh || now - ime_probe_tick_ >= 80)) {
        ime_probe_tick_ = now;
        ime_probe_pending_ = PostMessageW(async_window_, kMsgProbeIme, ++ime_probe_request_,
                                          reinterpret_cast<LPARAM>(raw_foreground_)) != FALSE;
    }
}

void KeyboardProcessor::RefreshImeState(WPARAM request, HWND foreground) {
    if (!hook_thread_) {
        return;
    }
    LPARAM published = -1;
    if (foreground && GetForegroundWindow() == foreground &&
        common::IsTextInputScenario(foreground)) {
        const auto start = common::QueryQpcNow();
        const auto result = ProbeChineseInputNow(foreground);
        published = result.chinese;
        const auto elapsed =
            common::QpcElapsedUs(start, common::QueryQpcNow(), control_->qpc_frequency());
        EmitDiagEvent(
            control_, DiagEventId::ImeProbe, elapsed > 15000 ? DiagLevel::Warn : DiagLevel::Info,
            {WindowToken(HwndId(foreground)), result.chinese, DiagCode(result.imm), result.window,
             DiagCode(result.message), result.error, elapsed, DiagCode(result.source)},
            kFlight);
    }
    PostThreadMessageW(hook_thread_id_, kMsgImeResult, request, published);
}

bool KeyboardProcessor::SetBridgeMode(bool enabled) {
    if (hook_thread_) {
        return PostThreadMessageW(hook_thread_id_, kMsgSetBridgeMode, enabled, 0) != FALSE;
    }
    if (!control_) {
        return false;
    }
    control_->SetFullPinyinBridge(enabled);
    return true;
}

void KeyboardProcessor::RefreshCodeTable() {
    if (!scheme_.direct_short_code_select || !code_table_->NeedsReload(table_path_)) {
        return;
    }
    auto next = std::make_unique<core::CodeTable>();
    if (next->Load(table_path_)) {
        std::unique_ptr<const core::CodeTable> snapshot = std::move(next);
        std::lock_guard<std::mutex> lock(table_mutex_);
        code_table_.swap(snapshot);
    }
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
    const auto raw = raw_buffer_.ActiveView();
    const auto previous = raw.substr(0, raw.size() - 1);
    if (candidate_seen_seq_ < raw_buffer_.ActiveSequence()) {
        return false;
    }
    core::IpcReadStatus status;
    unsigned attempts = 0;
    LONG version = 0;
    const auto ready = control_->CandidateReadyCode(status, &attempts, &version);
    const bool busy = status >= core::IpcReadStatus::BusyExhausted;
    if (busy != candidate_read_busy_ || control_->TraceEnabled()) {
        EmitDiagEvent(control_, DiagEventId::IpcReadResult,
                      busy != candidate_read_busy_ ? (busy ? DiagLevel::Warn : DiagLevel::Info)
                                                   : DiagLevel::Trace,
                      {DiagCode(IpcReadSlot::CandidateReadyCode), DiagCode(status), attempts,
                       DiagCode(version), ready.size(), DiagCode(seq)});
        candidate_read_busy_ = busy;
    }
    return ready == previous && GetTickCount64() - candidate_seen_tick_ <= 1500;
}

bool KeyboardProcessor::PostAction(UINT message, WPARAM wparam, LPARAM lparam,
                                   AsyncActionKind action, HWND foreground) {
    const BOOL post = PostMessageW(async_window_, message, wparam, lparam);
    const DWORD error = post ? ERROR_SUCCESS : GetLastError();
    EmitDiagEvent(control_, DiagEventId::AsyncAction, post ? DiagLevel::Info : DiagLevel::Warn,
                  {DiagCode(action), post != FALSE, error, WindowToken(HwndId(foreground))},
                  post ? kFlight : 0);
    return post != FALSE;
}

bool KeyboardProcessor::TryScheduleDirectSimpleSelection(WORD key) {
    const std::size_t len = raw_buffer_.ActiveLength();
    if (!scheme_.direct_short_code_select || len == 0 || len > scheme_.short_code_max_len) {
        return false;
    }
    std::string code = raw_buffer_.ActiveKeys();
    std::vector<std::string> matches;
    {
        std::unique_lock<std::mutex> lock(table_mutex_, std::try_to_lock);
        if (!lock.owns_lock() || !code_table_->loaded()) {
            return false;
        }
        matches = code_table_->Matches(code, 3, aliases_, scheme_.alias_exclude_abbreviated);
    }
    const std::size_t index = (key == VK_OEM_1) ? 1 : 2;
    if (matches.size() <= index) {
        return false;
    }
    std::unique_ptr<DirectCommit> action(new DirectCommit{std::move(matches[index])});
    const bool post = PostAction(kMsgDirectCommit, reinterpret_cast<WPARAM>(raw_foreground_),
                                 reinterpret_cast<LPARAM>(action.get()),
                                 AsyncActionKind::DirectCommit, raw_foreground_);
    const DWORD error = post ? ERROR_SUCCESS : GetLastError();
    EmitDiagEvent(
        control_, DiagEventId::SelectionDecision, post ? DiagLevel::Info : DiagLevel::Warn,
        {DiagCode(SelectionRoute::Direct), len, matches.size(), index, post, error}, kFlight);
    if (!post) {
        return false;
    }
    action.release();
    raw_buffer_.ClearActive();
    key_state_.ResetSelection();
    PublishRaw(RawReason::DirectSelection, RawOperation::Clear, len);
    return true;
}

// 空格接管：只有「组码非空 + 词表命中 + 豆包候选就绪码与镜像对得上 + 候选序号不落后」
// 同时成立，才由我们直上屏第一条。任何一条不满足一律放行，宁可让豆包自己提交，也不吞空格。
//
// 注意：不能用 control_->CompositionActive() 当门槛 —— 它由客户端钩子写入，而豆包走 TSF，
// 客户端在豆包窗口里探测结果是 inactive（见 composition_probe tsf=inactive），
// 拿它当判据会让接管永不触发（2026-12-06 15:15 pkq 复现即为此）。
bool KeyboardProcessor::TryScheduleSpaceCommit(HWND foreground) {
    const std::size_t len = raw_buffer_.ActiveLength();
    std::string code = len != 0 ? raw_buffer_.ActiveKeys() : std::string();
    const bool composition = control_ && control_->CompositionActive();

    std::vector<std::string> matches;
    bool table_ready = false;
    if (len != 0) {
        std::unique_lock<std::mutex> lock(table_mutex_, std::try_to_lock);
        if (lock.owns_lock() && code_table_->loaded()) {
            table_ready = true;
            matches = code_table_->Matches(code, 1, aliases_, scheme_.alias_exclude_abbreviated);
        }
    }

    core::IpcReadStatus status;
    unsigned attempts = 0;
    LONG version = 0;
    std::string ready;
    if (control_ && table_ready) {
        ready = control_->CandidateReadyCode(status, &attempts, &version);
    }
    const bool exact = !ready.empty() && ready == code;
    const bool lagged = !exact && !ready.empty() && ready.size() + 1 == code.size() &&
                        code.compare(0, ready.size(), ready) == 0;
    const LONG ready_seq = control_ ? control_->CandidateReadySeq() : 0;
    const std::int32_t raw_seq = raw_buffer_.ActiveSequence();
    const bool fresh = control_ && ready_seq >= raw_seq;
    const bool take = table_ready && !matches.empty() && (exact || lagged) && fresh;

    EmitDiagEvent(control_, DiagEventId::SpaceGate, take ? DiagLevel::Info : DiagLevel::Trace,
                  {take ? 1u : 0u, composition, len, ready.size(), !matches.empty(),
                   exact ? 2u : (lagged ? 1u : 0u), DiagCode(ready_seq), DiagCode(raw_seq)},
                  kFlight);
    if (!take) {
        return false;
    }
    std::unique_ptr<DirectCommit> action(new DirectCommit{std::move(matches.front())});
    const bool post = PostAction(kMsgDirectCommit, reinterpret_cast<WPARAM>(foreground),
                                 reinterpret_cast<LPARAM>(action.get()),
                                 AsyncActionKind::DirectCommit, foreground);
    if (!post) {
        return false;
    }
    action.release();
    raw_buffer_.ClearActive();
    key_state_.ResetSelection();
    PublishRaw(RawReason::Commit, RawOperation::Clear, len);
    return true;
}

void KeyboardProcessor::ScheduleFlushAsLiteral(std::string text) {
    auto action = std::make_unique<std::string>(std::move(text));
    if (PostAction(kMsgFlushLiteral, reinterpret_cast<WPARAM>(raw_foreground_),
                   reinterpret_cast<LPARAM>(action.get()), AsyncActionKind::FlushLiteral,
                   raw_foreground_)) {
        action.release();
    }
}

void KeyboardProcessor::HandleAsyncDirectCommit(HWND foreground, LPARAM payload) {
    const std::unique_ptr<DirectCommit> action(reinterpret_cast<DirectCommit*>(payload));
    if (GetForegroundWindow() != foreground) {
        return;
    }
    const auto start = common::QueryQpcNow();
    SyntheticResult result;
    SendVirtualKey(VK_ESCAPE, false, result);
    SendVirtualKey(VK_ESCAPE, true, result);
    Sleep(15);
    if (GetForegroundWindow() == foreground) {
        SendUnicodeUtf8(action->text, result);
    }
    ReportSynthetic(control_, SyntheticActionKind::DirectCommit, result, start);
}

void KeyboardProcessor::HandleAsyncFlushLiteral(HWND foreground, LPARAM payload) {
    const std::unique_ptr<std::string> text(reinterpret_cast<std::string*>(payload));
    if (GetForegroundWindow() != foreground) {
        return;
    }
    const auto start = common::QueryQpcNow();
    SyntheticResult result;
    SendVirtualKey(VK_ESCAPE, false, result);
    SendVirtualKey(VK_ESCAPE, true, result);
    Sleep(15);
    if (GetForegroundWindow() == foreground) {
        const HWND target = FocusedControl(foreground);
        for (const char ch : *text) {
            ++result.requested;
            SetLastError(ERROR_SUCCESS);
            if (!SendMessageTimeoutW(target, WM_CHAR, static_cast<WPARAM>(ch), 0, SMTO_ABORTIFHUNG,
                                     40, nullptr)) {
                result.error = GetLastError();
                break;
            }
            ++result.sent;
        }
    }
    ReportSynthetic(control_, SyntheticActionKind::FlushLiteral, result, start);
}

void KeyboardProcessor::HandleAsyncKey(WORD key, HWND foreground) {
    if (GetForegroundWindow() != foreground) {
        return;
    }
    const auto start = common::QueryQpcNow();
    SyntheticResult result;
    if (SendVirtualKey(key, false, result)) {
        Sleep(15);
        SendVirtualKey(key, true, result);
    }
    ReportSynthetic(control_, SyntheticActionKind::AsyncKey, result, start);
}

void KeyboardProcessor::DiscardPendingActions() {
    MSG msg{};
    while (PeekMessageW(&msg, async_window_, kMsgDirectCommit, kMsgFlushLiteral, PM_REMOVE)) {
        if (msg.message == kMsgDirectCommit) {
            delete reinterpret_cast<DirectCommit*>(msg.lParam);
        } else if (msg.message == kMsgFlushLiteral) {
            delete reinterpret_cast<std::string*>(msg.lParam);
        }
    }
}

void KeyboardProcessor::ReleaseAliasKey() {
    if (alias_down_mapped_) {
        const auto start = common::QueryQpcNow();
        SyntheticResult result;
        SendVirtualKey(alias_down_mapped_, true, result);
        ReportSynthetic(control_, SyntheticActionKind::AliasKey, result, start);
        alias_down_physical_ = 0;
        alias_down_mapped_ = 0;
    }
}

LRESULT KeyboardProcessor::ProcessKey(int code, WPARAM type, const KBDLLHOOKSTRUCT* event) {
    const auto start = common::QueryQpcNow();
    const auto callback = control_->MarkLlEnter();
    const bool synthetic = event->dwExtraInfo == kSyntheticKeyTag;
    // 每键留痕：只要钩子收到键就一定有一条。用来判定「钩子没收到键」（整段空白）
    // 与「收到键但拒绝处理」（有 ll_key、无 raw 变化）这两件事。
    const auto key_tick = GetTickCount64();
    const auto key_gap = last_ll_key_tick_ ? key_tick - last_ll_key_tick_ : 0;
    last_ll_key_tick_ = key_tick;
    EmitDiagEvent(
        control_, DiagEventId::LlKey, DiagLevel::Info,
        {event->vkCode, (type == WM_KEYDOWN || type == WM_SYSKEYDOWN) ? 1ull : 0ull, key_gap,
         input_scenario_ ? 1ull : 0ull, chinese_input_ ? 1ull : 0ull, raw_buffer_.ActiveLength(),
         event->flags, synthetic ? 1ull : 0ull},
        kFlight);
    const auto before = KeyStateBits();
    auto reason = RawReason::None;
    const bool swallowed = !synthetic && ProcessKeyLocal(type, *event, reason);
    const auto after = KeyStateBits();
    if (before != after) {
        EmitDiagEvent(control_, DiagEventId::KeyStateChange, DiagLevel::Info,
                      {before, after, WindowToken(raw_buffer_.ActiveWindow()), DiagCode(reason),
                       raw_buffer_.Generation(), DiagCode(raw_buffer_.ActiveSequence())},
                      kFlight);
    }
    const auto local_end = common::QueryQpcNow();
    const auto result =
        swallowed ? 1 : CallNextHookEx(nullptr, code, type, reinterpret_cast<LPARAM>(event));
    const auto end = common::QueryQpcNow();
    control_->MarkLlExit();
    ReportSlowCallback(callback, start, local_end, end, !swallowed);
    return result;
}

void KeyboardProcessor::ReportSlowCallback(std::uint64_t callback, std::uint64_t start,
                                           std::uint64_t local_end, std::uint64_t end,
                                           bool forwarded) {
    const auto frequency = control_->qpc_frequency();
    const auto total = common::QpcElapsedUs(start, end, frequency);
    if (total <= kSlowCallbackWarnUs) {
        return;
    }

    const auto now = GetTickCount64();
    const bool severe = total > kSlowCallbackErrorUs;
    auto& last = severe ? last_slow_error_ms_ : last_slow_warn_ms_;
    const bool summary = !last || now - last >= kSlowCallbackSummaryPeriodMs;
    if (summary) {
        last = now;
    }
    EmitDiagEvent(control_, DiagEventId::LlSlow, severe ? DiagLevel::Error : DiagLevel::Warn,
                  {callback, common::QpcElapsedUs(start, local_end, frequency),
                   common::QpcElapsedUs(local_end, end, frequency), total, forwarded},
                  summary ? 0 : kFlight);
}

void KeyboardProcessor::UpdateScenario(HWND foreground, DWORD pid) {
    const auto verdict = common::EvaluateTextInputScenario(foreground);
    if (scenario_initialized_ && verdict.text_input == input_scenario_) {
        return;
    }
    scenario_initialized_ = true;
    input_scenario_ = verdict.text_input;
    EmitDiagEvent(control_, DiagEventId::ScenarioChange, DiagLevel::Info,
                  {verdict.text_input, WindowToken(HwndId(foreground)), pid,
                   verdict.covers_monitor, verdict.maximized, verdict.framed,
                   verdict.shell_surface,
                   static_cast<std::uint64_t>(verdict.notification_state)},
                  0);
}

void KeyboardProcessor::HandleForegroundChange(HWND foreground, DWORD pid, DWORD tid) {
    const auto old_window = raw_buffer_.ActiveWindow();
    const auto old_pid = raw_buffer_.ActivePid();
    const auto old_len = raw_buffer_.ActiveLength();
    raw_foreground_ = foreground;
    punctuation_down_seen_.fill(false);
    suppress_tab_up_ = false;
    UpdateScenario(foreground, pid);
    scenario_tick_ = GetTickCount64();
    ReleaseAliasKey();
    key_state_.ResetSelection();
    foreground_tid_ = tid;
    core::RawSlotChange change;
    raw_buffer_.SetForeground(HwndId(foreground), pid, &change);
    PublishRaw(RawReason::Foreground, RawOperation::Restore, old_len);
    EmitDiagEvent(control_, DiagEventId::ForegroundChange, DiagLevel::Info,
                  {WindowToken(HwndId(foreground)), WindowToken(old_window), pid, old_pid, old_len,
                   raw_buffer_.ActiveLength(), raw_buffer_.Generation(),
                   DiagCode(raw_buffer_.ActiveSequence())},
                  kFlight);
    EmitDiagEvent(control_, DiagEventId::RawSlotChange,
                  change.evicted_slots ? DiagLevel::Warn : DiagLevel::Info,
                  {WindowToken(HwndId(foreground)), pid, change.evicted_slots,
                   change.pending_applied, change.pending_stale, change.existing},
                  change.evicted_slots ? 0 : kFlight);
    PostMessageW(async_window_, kMsgForegroundChanged, 0, 0);
}

bool KeyboardProcessor::ProcessKeyLocal(WPARAM type, const KBDLLHOOKSTRUCT& event,
                                        RawReason& reason) {
    if (ConsumePendingExternalReset()) {
        reason = RawReason::ExternalReset;
    }

    const HWND foreground = GetForegroundWindow();
    DWORD pid = 0;
    const DWORD tid = foreground ? GetWindowThreadProcessId(foreground, &pid) : 0;
    const bool foreground_changed = foreground != raw_foreground_ || pid != raw_buffer_.ActivePid();
    if (foreground_changed) {
        reason = RawReason::Foreground;
        HandleForegroundChange(foreground, pid, tid);
    }

    const bool down = type == WM_KEYDOWN || type == WM_SYSKEYDOWN;
    const DWORD vk = event.vkCode;
    const auto key = ClassifyKey(vk);
    // 场景每秒最多重算一次：全屏状态可能在不变更前台窗口的情况下切换。
    const ULONGLONG now_tick = GetTickCount64();
    if (now_tick - scenario_tick_ >= 1000) {
        scenario_tick_ = now_tick;
        const bool was_scenario = input_scenario_;
        UpdateScenario(foreground, pid);
        if (was_scenario && !input_scenario_) {
            ReleaseAliasKey();
        }
    }
    if (!input_scenario_) {
        // 全屏图形界面：完全透传，不记组码、不改键、不拦 Tab、不探测 IME。
        ReleaseAliasKey();
        return false;
    }
    const unsigned punct_index = static_cast<unsigned>(vk) & 0xFFu;
    if (down && key == core::RawKey::Punctuation) {
        punctuation_down_seq_[punct_index] = raw_buffer_.ActiveSequence();
        punctuation_down_seen_[punct_index] = true;
    }
    const bool control_key = vk == VK_CONTROL || vk == VK_LCONTROL || vk == VK_RCONTROL;
    const bool alt_key = vk == VK_MENU || vk == VK_LMENU || vk == VK_RMENU;
    UpdateImeState(foreground_changed,
                   (!down && (key == core::RawKey::Shift || key == core::RawKey::CapsLock ||
                              control_key || vk == VK_SPACE)));

    SelectionKey* selection = nullptr;
    if (vk == VK_OEM_1 || vk == VK_OEM_7) {
        selection = &selection_keys_[vk == VK_OEM_1 ? 0 : 1];
    }
    if (selection && selection->intercepted) {
        if (!down) {
            punctuation_down_seen_[punct_index] = false;
            if (selection->replacement) {
                PostAction(kMsgSelectionKey, selection->replacement,
                           reinterpret_cast<LPARAM>(selection->foreground),
                           AsyncActionKind::SelectionKey, selection->foreground);
            }
            *selection = {};
        }
        reason = RawReason::SelectionUp;
        NoteDecision(reason, key, down, true);
        return true;
    }
    if (!down && key == core::RawKey::Punctuation) {
        const bool known = punctuation_down_seen_[punct_index];
        const auto down_seq = punctuation_down_seq_[punct_index];
        punctuation_down_seen_[punct_index] = false;
        if (!known || down_seq != raw_buffer_.ActiveSequence()) {
            // A punctuation key held from before this raw code must not clear
            // the new composition when it is finally released.
            NoteDecision(RawReason::NonNavigationUp, key, down, false);
            return false;
        }
    }
    if (!down && vk == VK_SPACE && suppress_space_up_) {
        suppress_space_up_ = false;
        reason = RawReason::Commit;
        NoteDecision(reason, key, down, true);
        return true;
    }
    if (!down && vk == VK_TAB && suppress_tab_up_) {
        suppress_tab_up_ = false;
        reason = RawReason::PageUp;
        NoteDecision(reason, key, down, true);
        return true;
    }

    if (!chinese_input_ || key == core::RawKey::Shift || key == core::RawKey::CapsLock ||
        control_key || alt_key) {
        ReleaseAliasKey();
    }
    if (alias_down_mapped_ && vk == alias_down_physical_) {
        if (!down) {
            ReleaseAliasKey();
        } else {
            const auto start = common::QueryQpcNow();
            SyntheticResult result;
            SendVirtualKey(alias_down_mapped_, false, result);
            ReportSynthetic(control_, SyntheticActionKind::AliasKey, result, start);
        }
        reason = RawReason::AliasRepeat;
        NoteDecision(reason, key, down, true);
        return true;
    }

    const bool shortcut =
        (GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0 || (GetAsyncKeyState(VK_MENU) & 0x8000) != 0 ||
        (GetAsyncKeyState(VK_LWIN) & 0x8000) != 0 || (GetAsyncKeyState(VK_RWIN) & 0x8000) != 0;
    const bool shift = (GetAsyncKeyState(VK_SHIFT) & 0x8000) != 0;
    const bool active_composition = control_ && control_->CompositionActive();

    if (chinese_input_ && down && !shortcut && !shift && raw_buffer_.ActiveLength() != 0) {
        if (vk == VK_SPACE && TryScheduleSpaceCommit(foreground)) {
            suppress_space_up_ = true;
            reason = RawReason::Commit;
            NoteDecision(reason, key, down, true);
            return true;
        }
        if (scheme_.enable_semicolon_apostrophe && selection) {
            if (TryScheduleDirectSimpleSelection(static_cast<WORD>(vk))) {
                selection->intercepted = true;
                reason = RawReason::DirectSelection;
                return true;
            }
            key_state_.SelectionPending();
            reason = RawReason::PendingSelection;
            const bool native = service_ && service_->NativeSelectionSupported();
            EmitDiagEvent(control_, DiagEventId::SelectionDecision, DiagLevel::Info,
                          {DiagCode(native ? SelectionRoute::Native : SelectionRoute::Legacy),
                           raw_buffer_.ActiveLength()},
                          kFlight);
            if (!native) {
                reason = RawReason::LegacySelection;
                const WORD replacement = vk == VK_OEM_1 ? '2' : '3';
                *selection = {true, replacement, foreground};
                const auto length = raw_buffer_.ActiveLength();
                raw_buffer_.ClearActive();
                PublishRaw(RawReason::LegacySelection, RawOperation::Clear, length);
                return true;
            }
        }
        if (scheme_.tab_page_down && vk == VK_TAB &&
            PostAction(kMsgPageKey, VK_OEM_PLUS, reinterpret_cast<LPARAM>(foreground),
                       AsyncActionKind::PageKey, foreground)) {
            reason = RawReason::PageUp;
            suppress_tab_up_ = true;
            return true;
        }
    }

    const char letter = key == core::RawKey::Letter ? static_cast<char>(vk - 'A' + 'a') : '\0';
    const bool caps_system = (GetKeyState(VK_CAPITAL) & 0x0001) != 0;
    if (key_state_.SyncCapsLock(caps_system)) {
        EmitDiagEvent(control_, DiagEventId::CapsResync, DiagLevel::Info,
                      {key_state_.CapsLockOn(), caps_system, input_scenario_,
                       raw_buffer_.ActiveLength()},
                      0);
    }
    const auto before = raw_buffer_.ActiveLength();
    auto result = key_state_.Apply(raw_buffer_, {key, down, letter, shift, shortcut},
                                   chinese_input_, active_composition);
    if (result.reason != RawReason::None) {
        if (result.cleared_pending) {
            reason = RawReason::PendingSelection;
        } else {
            reason = result.reason;
        }
    }
    if (result.effect == core::RawKeyEffect::FlushLiteral) {
        PublishRaw(result.reason, RawOperation::Clear, before);
        ScheduleFlushAsLiteral(std::move(result.literal));
    } else if (result.effect == core::RawKeyEffect::Changed) {
        PublishRaw(
            result.reason,
            result.reason == RawReason::Backspace ? RawOperation::Backspace : RawOperation::Clear,
            before);
    } else if (result.effect == core::RawKeyEffect::Appended) {
        // Candidate callbacks use the four-code cache when available. Publish
        // the next physical key immediately, without waiting for the service.
        const std::size_t len = raw_buffer_.ActiveLength();
        // 飞键（音节级双拼别名映射，qo->qx 等）：必须在此处把第二键换成映射键，
        // 豆包原生候选才会按映射音生成。只在中文态且豆包确实为上一前缀建过候选
        // （DoubaoVerifiedRaw）时改键；英文/非组码态保持原键，避免 x+o 变成 xq。
        // 快速连打时候选痕迹可能来不及建立，此时宁可不映射也绝不误改键。
        const bool bridge_active = control_ && control_->FullPinyinBridge();
        char mapped = letter;
        if (!bridge_active && scheme_.alias_remap_input_keys && !aliases_.empty() &&
            len <= aliases_.max_len() && (len % 2) == 0 && result.previous_letter &&
            chinese_input_ && (active_composition || DoubaoVerifiedRaw())) {
            const char candidate = aliases_.MapPairSecond(result.previous_letter, letter);
            if (candidate != letter) {
                mapped = candidate;
            }
        }
        if (result.cleared_pending) {
            NoteRaw(RawOperation::Clear, RawReason::PendingSelection, before, 0, false);
        }
        PublishRaw(result.reason, RawOperation::Append, result.cleared_pending ? 0 : before);
        if (scheme_.aux_enabled && len == scheme_.aux_base_len + 1) {
            EmitDiagEvent(control_, DiagEventId::CacheWait, DiagLevel::Info,
                          {DiagCode(raw_buffer_.ActiveSequence()),
                           DiagCode(control_->CacheReadySeq()), 0, core::kDiagNotRun},
                          kFlight);
        }
        const WORD mapped_key = static_cast<WORD>(mapped - 'a' + 'A');
        if (mapped != letter) {
            const auto start = common::QueryQpcNow();
            SyntheticResult sent;
            const bool injected = SendVirtualKey(mapped_key, false, sent);
            ReportSynthetic(control_, SyntheticActionKind::AliasKey, sent, start);
            if (injected) {
                alias_down_physical_ = static_cast<WORD>(vk);
                alias_down_mapped_ = mapped_key;
                return true;
            }
        }
    } else if (result.reason != RawReason::None &&
               (before || result.reason == RawReason::UppercaseSuppressed ||
                control_->TraceEnabled())) {
        NoteDecision(result.reason, key, down, false);
    }
    return false;
}

}  // namespace doubao_table::loader
#endif
