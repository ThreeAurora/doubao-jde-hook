#include "loader/tray.h"

#ifdef _WIN64
#include "loader/settings.h"

#include <atomic>

namespace doubao_table::loader {
namespace {

constexpr UINT_PTR kTrayRefreshTimer = 1;

constexpr UINT kMenuAutoStart = 1001;
constexpr UINT kMenuSingleChar = 1002;
constexpr UINT kMenuFullPinyinBridge = 1005;
constexpr UINT kMenuDisable = 1003;
constexpr UINT kMenuExit = 1004;
constexpr UINT kMenuTrace = 1006;
constexpr UINT kMenuSnapshot = 1007;
constexpr UINT kMenuLogs = 1008;
using common::DiagCode;
using common::EmitDiagEvent;
using core::DiagEventId;
using core::DiagLevel;
using core::LoaderOperationKind;
using core::PumpStage;

constexpr UINT kTrayRefreshPeriodMs = 2000;

TrayApp* g_tray_app = nullptr;

PumpStage PumpStageForMessage(UINT message) {
    switch (message) {
        case kMsgForegroundChanged:
            return PumpStage::RegisterForegroundClient;
        case kMsgProbeIme:
            return PumpStage::ProbeIme;
        case kMsgSelectionKey:
        case kMsgPageKey:
        case kMsgDirectCommit:
        case kMsgFlushLiteral:
            return PumpStage::DispatchAction;
        default:
            return PumpStage::Idle;
    }
}

class PumpActivity {
public:
    PumpActivity(DiagCollector& diagnostics, PumpStage stage)
        : diagnostics_(diagnostics), active_(stage != PumpStage::Idle) {
        if (active_) {
            diagnostics_.Pulse(stage);
        }
    }
    ~PumpActivity() {
        if (active_) {
            diagnostics_.Pulse(PumpStage::Idle);
        }
    }

private:
    DiagCollector& diagnostics_;
    bool active_;
};

}  // namespace

TrayApp::TrayApp(const std::wstring& exe_path, ipc::ControlOwner* control, ServiceManager* service,
                 KeyboardProcessor* keyboard, DiagCollector& diagnostics)
    : exe_path_(exe_path),
      control_(control),
      service_(service),
      keyboard_(keyboard),
      diagnostics_(diagnostics) {}

struct TrayApp::AutoStartState {
    explicit AutoStartState(std::wstring exe) : exe_path(std::move(exe)) {}
    ~AutoStartState() {
        if (wake) {
            CloseHandle(wake);
        }
        if (done) {
            CloseHandle(done);
        }
    }

    const std::wstring exe_path;
    HANDLE wake = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    HANDLE done = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::atomic<bool> enabled{false};
    std::atomic<bool> known{false};
    std::atomic<bool> stop{false};
    std::atomic<int> request{-1};
};

void TrayApp::StartAutoStartWorker() {
    try {
        auto_start_ = std::make_shared<AutoStartState>(exe_path_);
        if (!auto_start_->wake || !auto_start_->done) {
            return;
        }
        auto_start_thread_ = std::thread([state = auto_start_] {
            try {
                bool first = true;
                while (!state->stop.load(std::memory_order_acquire)) {
                    const int request = state->request.exchange(-1, std::memory_order_relaxed);
                    if (request >= 0) {
                        SetAutoStart(state->exe_path, request == 1);
                    }
                    const bool enabled = IsAutoStartEnabled();
                    if (first && enabled && request == -1 &&
                        !state->stop.load(std::memory_order_acquire)) {
                        SetAutoStart(state->exe_path, true);
                    }
                    first = false;
                    state->enabled.store(enabled, std::memory_order_relaxed);
                    state->known.store(true, std::memory_order_release);
                    if (state->stop.load(std::memory_order_acquire)) {
                        break;
                    }
                    WaitForSingleObject(state->wake, 30000);
                }
            } catch (...) {
                state->known.store(false, std::memory_order_release);
            }
            SetEvent(state->done);
        });
    } catch (...) {
        EmitDiagEvent(
            control_, DiagEventId::LoaderOperation, DiagLevel::Warn,
            {DiagCode(LoaderOperationKind::QueryAutoStart), false, ERROR_NOT_ENOUGH_MEMORY});
    }
}

void TrayApp::StopAutoStartWorker() {
    if (!auto_start_thread_.joinable()) {
        return;
    }
    auto_start_->stop.store(true, std::memory_order_release);
    SetEvent(auto_start_->wake);
    if (WaitForSingleObject(auto_start_->done, 100) == WAIT_OBJECT_0) {
        auto_start_thread_.join();
    } else {
        auto_start_thread_.detach();
    }
}

LRESULT CALLBACK TrayApp::WindowProc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    if (g_tray_app) {
        return g_tray_app->HandleMessage(window, message, wparam, lparam);
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

void TrayApp::ShowMenu() {
    if (!control_) {
        return;
    }
    bool single_char = false;
    bool disabled = false;
    control_->ReadFlags(single_char, disabled);
    const bool bridge = control_->FullPinyinBridge();
    const bool auto_known = auto_start_ && auto_start_->known.load(std::memory_order_acquire);
    const bool auto_start = auto_known && auto_start_->enabled.load(std::memory_order_relaxed);

    HMENU menu = CreatePopupMenu();
    if (!menu) {
        return;
    }
    AppendMenuW(menu, MF_STRING | (auto_start ? MF_CHECKED : 0) | (auto_known ? 0 : MF_GRAYED),
                kMenuAutoStart, L"开机自启");
    AppendMenuW(menu, MF_STRING | (single_char ? MF_CHECKED : 0), kMenuSingleChar, L"仅挂接单字");
    AppendMenuW(menu, MF_STRING | (bridge ? MF_CHECKED : 0), kMenuFullPinyinBridge,
                L"全拼简句模式（豆包需切全拼）");
    AppendMenuW(menu, MF_STRING | (disabled ? MF_CHECKED : 0), kMenuDisable, L"关闭挂接");
    const bool show_diagnostics = ReadSetting(L"DeveloperMode", 0) != 0;
    if (show_diagnostics) {
        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(menu, MF_STRING | (diagnostics_.TraceEnabled() ? MF_CHECKED : 0), kMenuTrace,
                    L"详细诊断（10分钟）");
        AppendMenuW(menu, MF_STRING, kMenuSnapshot, L"导出诊断快照");
        AppendMenuW(menu, MF_STRING, kMenuLogs, L"打开日志目录");
    }
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, kMenuExit, L"退出");

    POINT pt{};
    GetCursorPos(&pt);
    SetForegroundWindow(window_);
    const UINT cmd =
        TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, 0, window_, nullptr);
    DestroyMenu(menu);

    switch (cmd) {
        case kMenuAutoStart:
            if (auto_known) {
                auto_start_->request.store(auto_start ? 0 : 1, std::memory_order_relaxed);
                SetEvent(auto_start_->wake);
            }
            break;
        case kMenuSingleChar:
            single_char = !single_char;
            control_->SetSingleChar(single_char);
            WriteSetting(L"SingleChar", single_char ? 1 : 0);
            break;
        case kMenuFullPinyinBridge: {
            const bool next = !bridge;
            if (keyboard_ && keyboard_->SetBridgeMode(next)) {
                WriteSetting(L"FullPinyinBridge", next ? 1 : 0);
            }
            break;
        }
        case kMenuDisable:
            disabled = !disabled;
            control_->SetInsertEnabled(!disabled);
            WriteSetting(L"Disabled", disabled ? 1 : 0);
            break;
        case kMenuTrace:
            diagnostics_.ToggleTrace();
            break;
        case kMenuSnapshot:
            diagnostics_.RequestSnapshot();
            break;
        case kMenuLogs: {
            const auto path = diagnostics_.Directory();
            if (path.empty()) {
                const auto message = L"当前会话日志目录尚不可用，错误码 " +
                                     std::to_wstring(diagnostics_.LastWriteError());
                MessageBoxW(window_, message.c_str(), L"豆包简单鹤", MB_ICONWARNING);
            } else {
                const auto result = reinterpret_cast<INT_PTR>(
                    ShellExecuteW(window_, L"open", path.c_str(), nullptr, nullptr, SW_SHOWNORMAL));
                if (result <= 32) {
                    EmitDiagEvent(
                        control_, DiagEventId::LoaderOperation, DiagLevel::Warn,
                        {DiagCode(LoaderOperationKind::OpenLogDirectory), false, DiagCode(result)});
                }
            }
            break;
        }
        case kMenuExit:
            control_->SetInsertEnabled(false);
            PostQuitMessage(0);
            break;
        default:
            break;
    }
    PostMessageW(window_, WM_NULL, 0, 0);
}

LRESULT TrayApp::HandleMessage(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    PumpActivity activity(diagnostics_, PumpStageForMessage(message));
    switch (message) {
        case kMsgTrayCallback:
            if (lparam == WM_RBUTTONUP || lparam == WM_CONTEXTMENU || lparam == WM_LBUTTONDBLCLK) {
                ShowMenu();
            }
            return 0;
        case WM_TIMER:
            if (wparam == kTrayRefreshTimer) {
                const auto now = GetTickCount64();
                const auto age = last_tick_ms_ ? now - last_tick_ms_ : 0;
                last_tick_ms_ = now;
                const auto start = common::QueryQpcNow();
                diagnostics_.Pulse(PumpStage::RefreshCodeTable);
                if (keyboard_) {
                    keyboard_->RefreshCodeTable();
                }
                const auto middle = common::QueryQpcNow();
                diagnostics_.Pulse(PumpStage::RegisterForegroundClient);
                if (service_) {
                    service_->EnsureClientHookForForeground();
                }
                const auto end = common::QueryQpcNow();
                diagnostics_.Pulse(PumpStage::Idle);
                const auto frequency = control_->qpc_frequency();
                EmitDiagEvent(
                    control_, DiagEventId::PumpTick, DiagLevel::Info,
                    {age, DiagCode(PumpStage::Idle), common::QpcElapsedUs(start, end, frequency),
                     kTrayRefreshPeriodMs, common::QpcElapsedUs(start, middle, frequency),
                     common::QpcElapsedUs(middle, end, frequency)},
                    core::kDiagFlagFlightOnly);
            }
            return 0;
        case kMsgForegroundChanged:
            if (service_) {
                service_->EnsureClientHookForForeground();
            }
            return 0;
        case kMsgProbeIme:
            if (keyboard_) {
                keyboard_->RefreshImeState(wparam, reinterpret_cast<HWND>(lparam));
            }
            return 0;
        case kMsgSelectionKey:
        case kMsgPageKey:
            if (keyboard_) {
                keyboard_->HandleAsyncKey(static_cast<WORD>(wparam),
                                          reinterpret_cast<HWND>(lparam));
            }
            return 0;
        case kMsgDirectCommit:
            if (keyboard_) {
                keyboard_->HandleAsyncDirectCommit(reinterpret_cast<HWND>(wparam), lparam);
            }
            return 0;
        case kMsgFlushLiteral:
            if (keyboard_) {
                keyboard_->HandleAsyncFlushLiteral(reinterpret_cast<HWND>(wparam), lparam);
            }
            return 0;
        case WM_CLOSE:
            PostQuitMessage(0);
            return 0;
        default:
            return DefWindowProcW(window, message, wparam, lparam);
    }
}

int TrayApp::Run(HINSTANCE instance) {
    diagnostics_.Pulse(PumpStage::Startup);
    constexpr wchar_t kClassName[] = L"DoubaoTableTrayWindow";
    HICON app_icon = LoadIconW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1));
    if (!app_icon) {
        app_icon = LoadIconW(nullptr, IDI_APPLICATION);
    }
    WNDCLASSW wc{};
    wc.lpfnWndProc = &WindowProc;
    wc.hInstance = instance;
    wc.lpszClassName = kClassName;
    wc.hIcon = app_icon;
    if (!RegisterClassW(&wc)) {
        return 5;
    }

    g_tray_app = this;
    window_ = CreateWindowExW(0, kClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, instance,
                              nullptr);
    if (!window_) {
        g_tray_app = nullptr;
        return 6;
    }

    icon_.cbSize = sizeof(icon_);
    icon_.hWnd = window_;
    icon_.uID = 1;
    icon_.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    icon_.uCallbackMessage = kMsgTrayCallback;
    icon_.hIcon = app_icon;
    lstrcpynW(icon_.szTip, L"豆包简单鹤", ARRAYSIZE(icon_.szTip));
    Shell_NotifyIconW(NIM_ADD, &icon_);

    if (service_) {
        service_->StartBackgroundThreads();
    }
    DWORD hook_error = ERROR_SUCCESS;
    if (keyboard_) {
        keyboard_->InstallHook(window_, hook_error);
    }
    if (!SetTimer(window_, kTrayRefreshTimer, kTrayRefreshPeriodMs, nullptr)) {
        EmitDiagEvent(control_, DiagEventId::LoaderOperation, DiagLevel::Error,
                      {DiagCode(LoaderOperationKind::StartTrayTimer), false, GetLastError()});
    }
    StartAutoStartWorker();
    diagnostics_.Pulse(PumpStage::Idle);
    EmitDiagEvent(control_, DiagEventId::PumpTick, DiagLevel::Info,
                  {0, DiagCode(PumpStage::Idle), 0, kTrayRefreshPeriodMs});

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    if (control_) {
        control_->SetInsertEnabled(false);
    }
    if (keyboard_) {
        keyboard_->UninstallHook();
        keyboard_->DiscardPendingActions();
    }
    StopAutoStartWorker();
    KillTimer(window_, kTrayRefreshTimer);
    Shell_NotifyIconW(NIM_DELETE, &icon_);
    DestroyWindow(window_);
    window_ = nullptr;
    if (service_) {
        service_->StopBackgroundThreads();
    }
    g_tray_app = nullptr;
    return 0;
}

}  // namespace doubao_table::loader
#endif
