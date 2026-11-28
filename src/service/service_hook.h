#pragma once

#ifdef _WIN64
#include <windows.h>

namespace doubao_table::service {

bool IsImeServiceProcess();
DWORD EnsureServiceHook(HMODULE hook_module);

}  // namespace doubao_table::service
#endif
