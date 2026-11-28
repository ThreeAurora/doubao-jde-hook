#pragma once

#ifdef _WIN64
#include <windows.h>

#include <string>

namespace doubao_table::loader {

struct PayloadPaths {
    std::wstring payload_dir;
    std::wstring dll_path;
    std::wstring table_path;
    std::wstring aux_path;
    std::wstring scheme_path;
};

// Prefer side-by-side DoubaoTableHook.dll next to the executable; otherwise
// extract embedded RCDATA resources (101=DLL, 102=code_table.txt, 104=aux1.tsv)
// to %LOCALAPPDATA%\DoubaoTableHook\<exe_mtime>\.
bool ResolvePayload(const std::wstring& app_dir, const std::wstring& exe_path,
                    PayloadPaths& out);

// Mirror diag.flag into payload_dir when diagnostics are enabled in app_dir.
void PropagateDiagFlag(const std::wstring& app_dir, const std::wstring& payload_dir);

}  // namespace doubao_table::loader
#endif
