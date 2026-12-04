#pragma once

#include <windows.h>
#include <shellapi.h>

namespace doubao_table::common {

// 判断前台窗口是否值得输入法介入。
//
// 不认进程名，只认场景：全屏图形界面（游戏、全屏视频、投屏）没有真正的
// 文本输入控件，对它做键盘钩子、DLL 注入和 IME 探测只会有副作用——
// 输入延迟、Tab 被吞、候选/光标闪动。这类窗口一律按纯透传处理。
inline bool IsTextInputScenario(HWND foreground) {
    if (!foreground) {
        return false;
    }
    // 覆盖整块显示器（连任务栏区域一起）→ 全屏独占或无边框全屏。
    RECT window{};
    if (GetWindowRect(foreground, &window)) {
        const HMONITOR monitor = MonitorFromWindow(foreground, MONITOR_DEFAULTTONEAREST);
        MONITORINFO info{};
        info.cbSize = sizeof(info);
        if (monitor && GetMonitorInfoW(monitor, &info)) {
            const RECT& screen = info.rcMonitor;
            if (window.left <= screen.left + 2 && window.top <= screen.top + 2 &&
                window.right >= screen.right - 2 && window.bottom >= screen.bottom - 2) {
                return false;
            }
        }
    }
    // 系统级全屏信号：D3D 独占全屏或演示模式。
    QUERY_USER_NOTIFICATION_STATE state = QUNS_ACCEPTS_NOTIFICATIONS;
    if (SUCCEEDED(SHQueryUserNotificationState(&state)) &&
        (state == QUNS_RUNNING_D3D_FULL_SCREEN || state == QUNS_PRESENTATION_MODE)) {
        return false;
    }
    return true;
}

}  // namespace doubao_table::common
