#include "loader/tray.h"

#ifdef _WIN64
#include "loader/settings.h"

namespace doubao_table::loader {
namespace {

constexpr UINT_PTR kServiceTimer = 1;
constexpr UINT kMenuAutoStart = 1001;
constexpr UINT kMenuSingleChar = 1002;
constexpr UINT kMenuFullPinyinBridge = 1005;
constexpr UINT kMenuDisable = 1003;
constexpr UINT kMenuExit = 1004;

TrayApp* g_tray_app = nullptr;

}  // namespace

TrayApp::TrayApp(const std::wstring& exe_path, ipc::ControlOwner* control,
                 ServiceManager* service, KeyboardProcessor* keyboard)
    : exe_path_(exe_path), control_(control), service_(service), keyboard_(keyboard) {}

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
    const bool auto_start = IsAutoStartEnabled();

    HMENU menu = CreatePopupMenu();
    if (!menu) {
        return;
    }
    AppendMenuW(menu, MF_STRING | (auto_start ? MF_CHECKED : 0), kMenuAutoStart, L"开机自启");
    AppendMenuW(menu, MF_STRING | (single_char ? MF_CHECKED : 0), kMenuSingleChar, L"仅挂接单字");
    AppendMenuW(menu, MF_STRING | (bridge ? MF_CHECKED : 0), kMenuFullPinyinBridge,
                L"全拼简句模式（豆包需切全拼）");
    AppendMenuW(menu, MF_STRING | (disabled ? MF_CHECKED : 0), kMenuDisable, L"关闭挂接");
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
            SetAutoStart(exe_path_, !auto_start);
            break;
        case kMenuSingleChar:
            single_char = !single_char;
            control_->SetSingleChar(single_char);
            WriteSetting(L"SingleChar", single_char ? 1 : 0);
            break;
        case kMenuFullPinyinBridge: {
            const bool next = !bridge;
            control_->SetFullPinyinBridge(next);
            control_->BumpCompositionGeneration();
            WriteSetting(L"FullPinyinBridge", next ? 1 : 0);
            break;
        }
        case kMenuDisable:
            disabled = !disabled;
            control_->SetInsertEnabled(!disabled);
            WriteSetting(L"Disabled", disabled ? 1 : 0);
            break;
        case kMenuExit:
            control_->SetInsertEnabled(false);
            DestroyWindow(window_);
            break;
        default:
            break;
    }
    PostMessageW(window_, WM_NULL, 0, 0);
}

LRESULT TrayApp::HandleMessage(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    switch (message) {
        case kMsgTrayCallback:
            if (lparam == WM_RBUTTONUP || lparam == WM_CONTEXTMENU ||
                lparam == WM_LBUTTONDBLCLK) {
                ShowMenu();
            }
            return 0;
        case WM_TIMER:
            if (wparam == kServiceTimer && service_) {
                service_->EnsureServiceInjected();
                service_->EnsureClientHookForForeground();
                service_->CheckInsertAlive();
            }
            return 0;
        case kMsgSelectionKey:
            if (keyboard_) {
                keyboard_->HandleAsyncSelection();
            }
            return 0;
        case kMsgPageKey:
            if (keyboard_) {
                keyboard_->HandleAsyncPage();
            }
            return 0;
        case kMsgDirectCommit:
            if (keyboard_) {
                keyboard_->HandleAsyncDirectCommit();
            }
            return 0;
        case kMsgFlushLiteral:
            if (keyboard_) {
                keyboard_->HandleAsyncFlushLiteral();
            }
            return 0;
        case WM_CLOSE:
            Shell_NotifyIconW(NIM_DELETE, &icon_);
            DestroyWindow(window);
            return 0;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        default:
            return DefWindowProcW(window, message, wparam, lparam);
    }
}

int TrayApp::Run(HINSTANCE instance) {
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

    if (keyboard_) {
        keyboard_->SetAsyncWindow(window_);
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
        service_->EnsureServiceInjected();
        service_->StartBackgroundThreads();
    }
    SetTimer(window_, kServiceTimer, 2000, nullptr);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    if (service_) {
        service_->StopBackgroundThreads();
    }
    KillTimer(window_, kServiceTimer);
    Shell_NotifyIconW(NIM_DELETE, &icon_);
    if (keyboard_) {
        keyboard_->SetAsyncWindow(nullptr);
    }
    g_tray_app = nullptr;
    return 0;
}

}  // namespace doubao_table::loader
#endif
