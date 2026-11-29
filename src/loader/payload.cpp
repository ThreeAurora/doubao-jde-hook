#include "loader/payload.h"

#ifdef _WIN64
#include <cwchar>

namespace doubao_table::loader {
namespace {

constexpr int kResourceHookDll = 101;
constexpr int kResourceCodeTable = 102;
constexpr int kResourceAux = 104;

bool FileExists(const std::wstring& path) {
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY);
}

bool FileHasSize(const std::wstring& path, ULONGLONG expected) {
    WIN32_FILE_ATTRIBUTE_DATA attrs{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &attrs)) {
        return false;
    }
    const ULONGLONG size = (static_cast<ULONGLONG>(attrs.nFileSizeHigh) << 32) | attrs.nFileSizeLow;
    return size == expected;
}

bool ExtractResource(int id, const std::wstring& path, unsigned bit, PayloadPaths& out) {
    HRSRC resource = FindResourceW(nullptr, MAKEINTRESOURCEW(id), RT_RCDATA);
    if (!resource) {
        out.error = GetLastError();
        return false;
    }
    const DWORD size = SizeofResource(nullptr, resource);
    HGLOBAL loaded = LoadResource(nullptr, resource);
    const void* data = loaded ? LockResource(loaded) : nullptr;
    if (!data || size == 0) {
        out.error = ERROR_RESOURCE_DATA_NOT_FOUND;
        return false;
    }
    if (FileHasSize(path, size)) {
        out.reused |= bit;
        return true;
    }
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        out.error = GetLastError();
        return false;
    }
    DWORD written = 0;
    const BOOL ok = WriteFile(file, data, size, &written, nullptr);
    out.error = ok ? (written == size ? ERROR_SUCCESS : ERROR_WRITE_FAULT) : GetLastError();
    CloseHandle(file);
    if (!out.error) {
        out.extracted |= bit;
    }
    return out.error == ERROR_SUCCESS;
}

}  // namespace

bool ResolvePayload(const std::wstring& app_dir, const std::wstring& exe_path, PayloadPaths& out) {
    const std::wstring external_dll = app_dir + L"\\DoubaoTableHook.dll";
    out.data_dir = app_dir;
    out.table_path = app_dir + L"\\code_table.txt";
    out.scheme_path = app_dir + L"\\scheme.ini";
    if (FileExists(external_dll)) {
        out.source = core::PayloadSource::SideBySide;
        out.payload_dir = app_dir;
        out.dll_path = external_dll;
        return true;
    }

    const bool use_embedded_tables =
        !FileExists(out.table_path) &&
        (FindResourceW(nullptr, MAKEINTRESOURCEW(kResourceCodeTable), RT_RCDATA) ||
         FindResourceW(nullptr, MAKEINTRESOURCEW(kResourceAux), RT_RCDATA));
    out.source = use_embedded_tables ? core::PayloadSource::SingleFile
                                     : core::PayloadSource::EmbeddedDll;
    wchar_t local_app_data[MAX_PATH];
    const DWORD length = GetEnvironmentVariableW(L"LOCALAPPDATA", local_app_data, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) {
        out.error = length ? ERROR_INSUFFICIENT_BUFFER : GetLastError();
        return false;
    }
    const std::wstring root = std::wstring(local_app_data) + L"\\DoubaoTableHook";
    wchar_t tag[64] = L"default";
    WIN32_FILE_ATTRIBUTE_DATA exe_attrs{};
    if (GetFileAttributesExW(exe_path.c_str(), GetFileExInfoStandard, &exe_attrs)) {
        std::swprintf(tag, ARRAYSIZE(tag), L"%08lX%08lX", exe_attrs.ftLastWriteTime.dwHighDateTime,
                      exe_attrs.ftLastWriteTime.dwLowDateTime);
    }
    const std::wstring payload = root + L"\\" + tag;
    CreateDirectoryW(root.c_str(), nullptr);
    CreateDirectoryW(payload.c_str(), nullptr);

    out.payload_dir = payload;
    out.dll_path = payload + L"\\DoubaoTableHook.dll";
    if (!ExtractResource(kResourceHookDll, out.dll_path, core::PayloadFileMask::kHookDll, out)) {
        return false;
    }
    if (!use_embedded_tables) {
        return true;
    }

    out.data_dir = payload;
    out.table_path = payload + L"\\code_table.txt";
    if (!FileExists(out.scheme_path)) {
        out.scheme_path = payload + L"\\scheme.ini";
    }
    return ExtractResource(kResourceCodeTable, out.table_path, core::PayloadFileMask::kCodeTable,
                           out) &&
           ExtractResource(kResourceAux, payload + L"\\aux1.tsv", core::PayloadFileMask::kAuxTable,
                           out);
}

}  // namespace doubao_table::loader
#endif
