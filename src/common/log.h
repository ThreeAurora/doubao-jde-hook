#pragma once

#ifdef _WIN32
#include <windows.h>
#endif

#include <string>

namespace doubao_table::common {

#ifdef _WIN32

// Unified lightweight file logger replacing the 8 ad-hoc loggers from v6.1.
// Supports live diag.flag polling (1s interval) and 4 MiB automatic rotation.
class FileLogger {
public:
    FileLogger() = default;

    void Configure(const std::wstring& directory, const std::wstring& filename,
                   bool require_diag_flag = true);

    bool IsEnabled();
    void Log(const char* component, const char* format, ...);
    void LogAlways(const char* component, const char* format, ...);

private:
    void WriteFormatted(const char* component, const char* format, va_list args);
    void RotateIfNeeded();

    std::wstring log_path_;
    std::wstring flag_path_;
    bool require_flag_ = true;
    bool cached_enabled_ = false;
    DWORD last_flag_check_ms_ = 0;
    unsigned int write_counter_ = 0;
};

#endif

}  // namespace doubao_table::common
