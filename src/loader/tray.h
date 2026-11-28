#pragma once

#ifdef _WIN64
#include "ipc/control_block.h"
#include "loader/diag_collector.h"
#include "loader/injector.h"
#include "loader/keyboard.h"

#include <shellapi.h>
#include <windows.h>

#include <memory>
#include <string>
#include <thread>

namespace doubao_table::loader {

class TrayApp {
public:
    TrayApp(const std::wstring& exe_path, ipc::ControlOwner* control, ServiceManager* service,
            KeyboardProcessor* keyboard, DiagCollector& diagnostics);

    int Run(HINSTANCE instance);

private:
    static LRESULT CALLBACK WindowProc(HWND window, UINT message, WPARAM wparam, LPARAM lparam);
    LRESULT HandleMessage(HWND window, UINT message, WPARAM wparam, LPARAM lparam);
    void ShowMenu();
    void StartAutoStartWorker();
    void StopAutoStartWorker();

    struct AutoStartState;

    std::wstring exe_path_;
    ipc::ControlOwner* control_ = nullptr;
    ServiceManager* service_ = nullptr;
    KeyboardProcessor* keyboard_ = nullptr;
    DiagCollector& diagnostics_;
    std::shared_ptr<AutoStartState> auto_start_;
    std::thread auto_start_thread_;

    std::uint64_t last_tick_ms_ = 0;
    HWND window_ = nullptr;
    NOTIFYICONDATAW icon_{};
};

}  // namespace doubao_table::loader
#endif
