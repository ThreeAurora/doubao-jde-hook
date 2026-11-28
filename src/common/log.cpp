#include "common/log.h"

#ifdef _WIN32

#include <cstdarg>
#include <cstdio>
#include <cstring>

namespace doubao_table::common {

void FileLogger::Configure(const std::wstring& directory, const std::wstring& filename,
                           bool require_diag_flag) {
    if (directory.empty() || filename.empty()) {
        log_path_.clear();
        flag_path_.clear();
        cached_enabled_ = false;
        return;
    }
    const bool has_sep = directory.back() == L'\\' || directory.back() == L'/';
    const std::wstring base = has_sep ? directory : (directory + L"\\");
    log_path_ = base + filename;
    flag_path_ = base + L"diag.flag";
    require_flag_ = require_diag_flag;
    last_flag_check_ms_ = 0;
    cached_enabled_ = !require_flag_ ||
                      GetFileAttributesW(flag_path_.c_str()) != INVALID_FILE_ATTRIBUTES;
}

bool FileLogger::IsEnabled() {
    if (log_path_.empty()) {
        return false;
    }
    if (!require_flag_) {
        return true;
    }
    const DWORD now = GetTickCount();
    if (now - last_flag_check_ms_ >= 1000) {
        last_flag_check_ms_ = now;
        cached_enabled_ = GetFileAttributesW(flag_path_.c_str()) != INVALID_FILE_ATTRIBUTES;
    }
    return cached_enabled_;
}

void FileLogger::RotateIfNeeded() {
    if ((write_counter_++ % 256) != 0) {
        return;
    }
    WIN32_FILE_ATTRIBUTE_DATA attrs{};
    if (GetFileAttributesExW(log_path_.c_str(), GetFileExInfoStandard, &attrs) &&
        attrs.nFileSizeHigh == 0 && attrs.nFileSizeLow > 4u * 1024u * 1024u) {
        MoveFileExW(log_path_.c_str(), (log_path_ + L".1").c_str(), MOVEFILE_REPLACE_EXISTING);
    }
}

void FileLogger::WriteFormatted(const char* component, const char* format, va_list args) {
    if (log_path_.empty()) {
        return;
    }
    RotateIfNeeded();
    SYSTEMTIME now{};
    GetLocalTime(&now);
    char line[1024];
    int used = std::snprintf(line, sizeof(line), "%04d-%02d-%02d %02d:%02d:%02d.%03d [%lu %lu] %s: ",
                             now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond,
                             now.wMilliseconds, GetCurrentProcessId(), GetCurrentThreadId(),
                             component ? component : "-");
    if (used < 0 || used >= static_cast<int>(sizeof(line))) {
        return;
    }
    std::vsnprintf(line + used, sizeof(line) - static_cast<std::size_t>(used), format, args);
    const std::size_t length = std::strlen(line);
    HANDLE file = CreateFileW(log_path_.c_str(), FILE_APPEND_DATA,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(file, line, static_cast<DWORD>(length), &written, nullptr);
        WriteFile(file, "\r\n", 2, &written, nullptr);
        CloseHandle(file);
    }
}

void FileLogger::Log(const char* component, const char* format, ...) {
    if (!IsEnabled()) {
        return;
    }
    va_list args;
    va_start(args, format);
    WriteFormatted(component, format, args);
    va_end(args);
}

void FileLogger::LogAlways(const char* component, const char* format, ...) {
    if (log_path_.empty()) {
        return;
    }
    va_list args;
    va_start(args, format);
    WriteFormatted(component, format, args);
    va_end(args);
}

}  // namespace doubao_table::common

#endif
