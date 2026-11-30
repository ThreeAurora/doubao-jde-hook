#pragma once

#ifdef _WIN64
#include "core/diag_event.h"

#include <windows.h>

#include <string>

namespace doubao_table::loader {

struct PayloadPaths {
    std::wstring payload_dir;
    std::wstring data_dir;
    std::wstring dll_path;
    std::wstring table_path;
    std::wstring scheme_path;
    core::PayloadSource source = core::PayloadSource::Unknown;
    unsigned extracted = 0;
    unsigned reused = 0;
    DWORD error = ERROR_SUCCESS;
};

// A build that embeds resource 102 is self-contained: always extract resources
// 101/102/104 to the local app data cache and ignore any data files beside the
// EXE. Only DLL-only development builds may use side-by-side/external data.
bool ResolvePayload(const std::wstring& app_dir, const std::wstring& exe_path, PayloadPaths& out);

}  // namespace doubao_table::loader
#endif
