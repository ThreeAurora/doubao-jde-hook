#pragma once

#ifdef _WIN64
#include "ipc/control_block.h"
#include "loader/injector.h"
#include "loader/keyboard.h"

#include <shellapi.h>
#include <windows.h>

#include <string>

namespace doubao_table::loader {

class TrayApp {
public:
    TrayApp(const std::wstring& exe_path, ipc::ControlOwner* control,
            ServiceManager* service, KeyboardProcessor* keyboard);

    int Run(HINSTANCE instance);

private:
    static LRESULT CALLBACK WindowProc(HWND window, UINT message, WPARAM wparam, LPARAM lparam);
    LRESULT HandleMessage(HWND window, UINT message, WPARAM wparam, LPARAM lparam);
    void ShowMenu();

    std::wstring exe_path_;
    ipc::ControlOwner* control_ = nullptr;
    ServiceManager* service_ = nullptr;
    KeyboardProcessor* keyboard_ = nullptr;

    HWND window_ = nullptr;
    NOTIFYICONDATAW icon_{};
};

}  // namespace doubao_table::loader
#endif
