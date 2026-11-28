#include "loader/payload.h"

#ifdef _WIN64
#include <cwchar>

namespace doubao_table::loader {
namespace {

constexpr int kResourceHookDll = 101;
constexpr int kResourceCodeTable = 102;
constexpr int kResourceAux = 104;

bool FileExists(const std::wstring& path) {
    return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

bool FileHasSize(const std::wstring& path, ULONGLONG expected) {
    WIN32_FILE_ATTRIBUTE_DATA attrs{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &attrs)) {
        return false;
    }
    const ULONGLONG size =
        (static_cast<ULONGLONG>(attrs.nFileSizeHigh) << 32) | attrs.nFileSizeLow;
    return size == expected;
}

bool ExtractResource(int id, const std::wstring& path) {
    HRSRC resource = FindResourceW(nullptr, MAKEINTRESOURCEW(id), RT_RCDATA);
    if (!resource) {
        return false;
    }
    const DWORD size = SizeofResource(nullptr, resource);
    HGLOBAL loaded = LoadResource(nullptr, resource);
    const void* data = loaded ? LockResource(loaded) : nullptr;
    if (!data || size == 0) {
        return false;
    }
    if (FileHasSize(path, size)) {
        return true;
    }
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    DWORD written = 0;
    const BOOL ok = WriteFile(file, data, size, &written, nullptr);
    CloseHandle(file);
    return ok && written == size;
}

}  // namespace

bool ResolvePayload(const std::wstring& app_dir, const std::wstring& exe_path,
                    PayloadPaths& out) {
    const std::wstring external_dll = app_dir + L"\\DoubaoTableHook.dll";
    if (FileExists(external_dll)) {
        out.payload_dir = app_dir;
        out.dll_path = external_dll;
        out.table_path = app_dir + L"\\code_table.txt";
        out.aux_path = app_dir + L"\\aux1.tsv";
        out.scheme_path = app_dir + L"\\scheme.ini";
        return true;
    }

    wchar_t local_app_data[MAX_PATH];
    const DWORD length = GetEnvironmentVariableW(L"LOCALAPPDATA", local_app_data, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) {
        return false;
    }
    const std::wstring root = std::wstring(local_app_data) + L"\\DoubaoTableHook";
    wchar_t tag[64] = L"default";
    WIN32_FILE_ATTRIBUTE_DATA exe_attrs{};
    if (GetFileAttributesExW(exe_path.c_str(), GetFileExInfoStandard, &exe_attrs)) {
        std::swprintf(tag, ARRAYSIZE(tag), L"%08lX%08lX",
                      exe_attrs.ftLastWriteTime.dwHighDateTime,
                      exe_attrs.ftLastWriteTime.dwLowDateTime);
    }
    const std::wstring payload = root + L"\\" + tag;
    CreateDirectoryW(root.c_str(), nullptr);
    CreateDirectoryW(payload.c_str(), nullptr);

    out.payload_dir = payload;
    out.dll_path = payload + L"\\DoubaoTableHook.dll";
    out.table_path = payload + L"\\code_table.txt";
    out.aux_path = payload + L"\\aux1.tsv";
    out.scheme_path = FileExists(app_dir + L"\\scheme.ini") ? (app_dir + L"\\scheme.ini")
                                                            : (payload + L"\\scheme.ini");

    return ExtractResource(kResourceHookDll, out.dll_path) &&
           ExtractResource(kResourceCodeTable, out.table_path) &&
           ExtractResource(kResourceAux, out.aux_path);
}

void PropagateDiagFlag(const std::wstring& app_dir, const std::wstring& payload_dir) {
    if (app_dir == payload_dir) {
        return;
    }
    if (!FileExists(app_dir + L"\\diag.flag")) {
        return;
    }
    const std::wstring target = payload_dir + L"\\diag.flag";
    HANDLE flag = CreateFileW(target.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (flag != INVALID_HANDLE_VALUE) {
        CloseHandle(flag);
    }
}

}  // namespace doubao_table::loader
#endif
