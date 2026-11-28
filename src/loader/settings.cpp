#include "loader/settings.h"

#ifdef _WIN64
#include <winreg.h>

namespace doubao_table::loader {
namespace {

constexpr wchar_t kSettingsKey[] = L"Software\\DoubaoTableHook";
constexpr wchar_t kRunKey[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t kRunValue[] = L"DoubaoTableHook";

bool RunSchTasks(const std::wstring& args) {
    std::wstring command = L"schtasks.exe " + args;
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION info{};
    if (!CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                        nullptr, nullptr, &startup, &info)) {
        return false;
    }
    WaitForSingleObject(info.hProcess, 10000);
    DWORD exit_code = 1;
    GetExitCodeProcess(info.hProcess, &exit_code);
    CloseHandle(info.hThread);
    CloseHandle(info.hProcess);
    return exit_code == 0;
}

}  // namespace

DWORD ReadSetting(const wchar_t* name, DWORD fallback) {
    DWORD value = fallback;
    DWORD size = sizeof(value);
    DWORD type = 0;
    if (RegGetValueW(HKEY_CURRENT_USER, kSettingsKey, name, RRF_RT_REG_DWORD, &type, &value,
                     &size) != ERROR_SUCCESS) {
        return fallback;
    }
    return value;
}

void WriteSetting(const wchar_t* name, DWORD value) {
    RegSetKeyValueW(HKEY_CURRENT_USER, kSettingsKey, name, REG_DWORD, &value, sizeof(value));
}

bool IsAutoStartEnabled() {
    return RunSchTasks(L"/query /tn \"DoubaoTableHook\" /fo CSV");
}

void SetAutoStart(const std::wstring& exe_path, bool enabled) {
    if (enabled) {
        HKEY key = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, kRunKey, 0, KEY_SET_VALUE, &key) == ERROR_SUCCESS) {
            RegDeleteValueW(key, kRunValue);
            RegCloseKey(key);
        }
        const std::wstring quoted = L"\"" + exe_path + L"\"";
        RunSchTasks(L"/create /tn \"DoubaoTableHook\" /tr " + quoted +
                    L" /sc ONLOGON /rl HIGHEST /f");
    } else {
        RunSchTasks(L"/delete /tn \"DoubaoTableHook\" /f");
    }
}

}  // namespace doubao_table::loader
#endif
