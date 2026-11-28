#pragma once

#ifdef _WIN32
#include <windows.h>
#endif

#include <climits>
#include <string>
#include <string_view>

namespace doubao_table::common {

#ifdef _WIN32

inline std::wstring ReadEnvVar(const wchar_t* name) {
    const DWORD required = GetEnvironmentVariableW(name, nullptr, 0);
    if (required == 0) {
        return {};
    }
    std::wstring value(required, L'\0');
    const DWORD length = GetEnvironmentVariableW(name, value.data(), required);
    if (length == 0 || length >= required) {
        return {};
    }
    value.resize(length);
    return value;
}

inline std::wstring Utf8ToWide(std::string_view text) {
    if (text.empty() || text.size() > static_cast<std::size_t>(INT_MAX) / sizeof(wchar_t) ||
        text.find('\0') != std::string_view::npos) {
        return {};
    }
    const int bytes = static_cast<int>(text.size());
    const int length =
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), bytes, nullptr, 0);
    if (length <= 0) {
        return {};
    }
    std::wstring wide(static_cast<std::size_t>(length), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), bytes, wide.data(),
                            length) != length) {
        return {};
    }
    return wide;
}

inline std::string WideToUtf8(const wchar_t* text, std::size_t length) {
    if (!text || length == 0 || length > 4096) {
        return {};
    }
    const int needed = WideCharToMultiByte(CP_UTF8, 0, text, static_cast<int>(length), nullptr, 0,
                                           nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string out(static_cast<std::size_t>(needed), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, text, static_cast<int>(length), out.data(), needed, nullptr,
                            nullptr) != needed) {
        return {};
    }
    return out;
}

inline std::wstring ModuleDirectoryOf(HMODULE module) {
    wchar_t path[MAX_PATH];
    const DWORD length = GetModuleFileNameW(module, path, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) {
        return {};
    }
    std::wstring full(path, length);
    const std::size_t slash = full.find_last_of(L"\\/");
    return slash == std::wstring::npos ? L"." : full.substr(0, slash);
}

#endif

}  // namespace doubao_table::common
