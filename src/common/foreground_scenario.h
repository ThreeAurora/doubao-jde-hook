#pragma once

#include <cstdint>
#include <windows.h>
#include <shellapi.h>

namespace doubao_table::common {

// 一次场景判定的完整依据，便于诊断日志记录"为什么这么判"。
struct ScenarioVerdict {
    bool text_input = true;        // 是否按文本输入场景处理
    bool covers_monitor = false;   // 窗口矩形覆盖整块显示器（含任务栏区域）
    bool maximized = false;        // WS_MAXIMIZE
    bool framed = false;           // 带标题栏（WS_CAPTION），普通应用窗口
    bool shell_surface = false;    // 桌面、任务栏、开始菜单等外壳窗口
    std::int32_t width = 0;
    std::int32_t height = 0;
    std::int32_t notification_state = 0;  // 仅记录，不参与判定
};

inline bool IsShellSurface(HWND hwnd) {
    if (!hwnd) {
        return false;
    }
    wchar_t name[64]{};
    if (!GetClassNameW(hwnd, name, static_cast<int>(sizeof(name) / sizeof(name[0])))) {
        return false;
    }
    const wchar_t* const kShellClasses[] = {
        L"Progman",                    // 桌面
        L"WorkerW",                    // 桌面壁纸层
        L"Shell_TrayWnd",              // 主任务栏
        L"Shell_SecondaryTrayWnd",     // 副屏任务栏
        L"Windows.UI.Core.CoreWindow", // 开始菜单 / 搜索等外壳
        L"ForegroundStaging",          // 前台切换过渡窗口
    };
    for (const wchar_t* shell : kShellClasses) {
        if (lstrcmpiW(name, shell) == 0) {
            return true;
        }
    }
    return false;
}

// 判断前台窗口是否值得输入法介入。
//
// 不认进程名，只认场景：全屏图形界面（游戏、全屏视频、投屏）没有真正的
// 文本输入控件，对它做键盘钩子、DLL 注入和 IME 探测只会有副作用——
// 输入延迟、Tab 被吞、候选/光标闪动。这类窗口一律按纯透传处理。
//
// 判定只依赖前台窗口自身的几何与样式，不用全局全屏信号：全屏游戏切到
// 后台时 SHQueryUserNotificationState 仍会报 QUNS_RUNNING_D3D_FULL_SCREEN，
// 照它判定会把前台普通窗口里的输入一起掐掉。
inline ScenarioVerdict EvaluateTextInputScenario(HWND foreground) {
    ScenarioVerdict verdict;
    if (!foreground) {
        // 切屏、游戏退出、UAC 桌面切换的瞬间拿不到前台窗口。
        // 此时必须放行：判成非输入场景会让钩子一直停摆到下一次前台变更。
        return verdict;
    }
    RECT window{};
    if (GetWindowRect(foreground, &window)) {
        verdict.width = window.right - window.left;
        verdict.height = window.bottom - window.top;
        const HMONITOR monitor = MonitorFromWindow(foreground, MONITOR_DEFAULTTONEAREST);
        MONITORINFO info{};
        info.cbSize = sizeof(info);
        if (monitor && GetMonitorInfoW(monitor, &info)) {
            const RECT& screen = info.rcMonitor;
            verdict.covers_monitor =
                window.left <= screen.left + 2 && window.top <= screen.top + 2 &&
                window.right >= screen.right - 2 && window.bottom >= screen.bottom - 2;
        }
    }
    verdict.maximized = IsZoomed(foreground) != FALSE;
    const LONG_PTR style = GetWindowLongPtrW(foreground, GWL_STYLE);
    verdict.framed = (style & WS_CAPTION) != 0;
    verdict.shell_surface = IsShellSurface(foreground);
    QUERY_USER_NOTIFICATION_STATE state = QUNS_ACCEPTS_NOTIFICATIONS;
    if (SUCCEEDED(SHQueryUserNotificationState(&state))) {
        verdict.notification_state = static_cast<std::int32_t>(state);
    }
    // 只有"盖满整块显示器的、非外壳的、不像普通应用窗口的"才算全屏内容。
    // 最大化且带标题栏的窗口是普通应用（含任务栏自动隐藏时铺满屏幕的情况），
    // 不算全屏内容；独占全屏/无边框全屏一般是不带标题栏的弹窗。
    const bool normal_window = verdict.maximized && verdict.framed;
    verdict.text_input =
        !(verdict.covers_monitor && !verdict.shell_surface && !normal_window);
    return verdict;
}

inline bool IsTextInputScenario(HWND foreground) {
    return EvaluateTextInputScenario(foreground).text_input;
}

}  // namespace doubao_table::common
