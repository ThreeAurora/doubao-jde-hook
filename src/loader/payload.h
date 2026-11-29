#pragma once

#ifdef _WIN64
#include "core/diag_event.h"

#include <windows.h>

#include <string>

namespace doubao_table::loader {

struct PayloadPaths {
    std::wstring payload_dir;
    std::wstring dll_path;
    std::wstring table_path;
    std::wstring aux_path;
    std::wstring scheme_path;
    core::PayloadSource source = core::PayloadSource::Unknown;
    unsigned extracted = 0;
    unsigned reused = 0;
    DWORD error = ERROR_SUCCESS;
};

// Prefer side-by-side DoubaoTableHook.dll next to the executable; otherwise
// extract embedded RCDATA resources (101=DLL, 102=code_table.txt, 104=aux1.tsv)
// to %LOCALAPPDATA%\DoubaoTableHook\<exe_mtime>\.
bool ResolvePayload(const std::wstring& app_dir, const std::wstring& exe_path, PayloadPaths& out);

}  // namespace doubao_table::loader
#endif
