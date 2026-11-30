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

// Every build is self-contained: resources 101/102/104 must all be present in
// the EXE. A missing resource is a build error; the loader never reads data
// files from beside the EXE.
bool ResolvePayload(const std::wstring& app_dir, const std::wstring& exe_path, PayloadPaths& out);

}  // namespace doubao_table::loader
#endif
