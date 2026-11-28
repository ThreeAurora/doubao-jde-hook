#pragma once

#include <windows.h>

namespace doubao_table {

#ifdef _WIN64
bool IsImeServiceProcess();
DWORD EnsureServiceHook(HMODULE hook_module);
#endif

}  // namespace doubao_table
