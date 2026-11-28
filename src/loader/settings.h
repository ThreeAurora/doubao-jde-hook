#pragma once

#ifdef _WIN64
#include <windows.h>

#include <string>

namespace doubao_table::loader {

DWORD ReadSetting(const wchar_t* name, DWORD fallback);
void WriteSetting(const wchar_t* name, DWORD value);

bool IsAutoStartEnabled();
void SetAutoStart(const std::wstring& exe_path, bool enabled);

}  // namespace doubao_table::loader
#endif
