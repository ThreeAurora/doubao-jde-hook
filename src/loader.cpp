#include "control.h"
#include "alias.h"
#include "code_table.h"
#include <imm.h>
#include <shellapi.h>
#include <winreg.h>

#ifdef _WIN64
#include <tlhelp32.h>

#include <algorithm>
#include <cstdio>
#include <cstdarg>
#include <cwchar>
#include <cstdint>
#endif

#include <string>
#include <vector>
#include <atomic>
#include <mutex>
#include <thread>

namespace {

std::wstring ModuleDirectory() {
    wchar_t path[MAX_PATH];
    const DWORD length = GetModuleFileNameW(nullptr, path, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) {
        return L".";
    }
    std::wstring value(path, length);
    return value.substr(0, value.find_last_of(L"\\/"));
}

#ifdef _WIN64
class LoaderLog {
public:
    explicit LoaderLog(const std::wstring& directory) :
        file_(GetFileAttributesW((directory + L"\\diag.flag").c_str()) == INVALID_FILE_ATTRIBUTES
                  ? INVALID_HANDLE_VALUE
                  : CreateFileW((directory + L"\\doubao-table-loader.log").c_str(),
                                FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr)) {}

    ~LoaderLog() {
        if (file_ != INVALID_HANDLE_VALUE) {
            CloseHandle(file_);
        }
    }

    void Write(const char* stage, DWORD error, DWORD service_pid = 0, DWORD session = 0) const {
        char line[200];
        const int length = std::snprintf(line, sizeof(line),
            "[%lu] %s service_pid=%lu session=%lu win32=%lu\r\n",
            GetCurrentProcessId(), stage, service_pid, session, error);
        if (file_ != INVALID_HANDLE_VALUE && length > 0 && length < static_cast<int>(sizeof(line))) {
            DWORD written;
            WriteFile(file_, line, static_cast<DWORD>(length), &written, nullptr);
        }
    }

private:
    HANDLE file_;
};

HMODULE InspectServiceModules(const LoaderLog& log, DWORD pid, DWORD session,
                              const std::wstring& dll_path) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) {
        log.Write("OpenProcess query", GetLastError(), pid, session);
        return nullptr;
    }
    CloseHandle(process);
    log.Write("OpenProcess query", ERROR_SUCCESS, pid, session);

    HANDLE modules = INVALID_HANDLE_VALUE;
    DWORD error = ERROR_SUCCESS;
    for (int attempt = 0; attempt < 3; ++attempt) {
        modules = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (modules != INVALID_HANDLE_VALUE) {
            break;
        }
        error = GetLastError();
        if (error != ERROR_BAD_LENGTH) {
            break;
        }
    }
    if (modules == INVALID_HANDLE_VALUE) {
        log.Write("CreateToolhelp32Snapshot modules", error, pid, session);
        return nullptr;
    }

    MODULEENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (!Module32FirstW(modules, &entry)) {
        log.Write("Module32FirstW", GetLastError(), pid, session);
        CloseHandle(modules);
        return nullptr;
    }
    HMODULE found = nullptr;
    do {
        if (_wcsicmp(entry.szModule, L"DoubaoTableHook.dll") == 0) {
            found = reinterpret_cast<HMODULE>(entry.modBaseAddr);
            log.Write(_wcsicmp(entry.szExePath, dll_path.c_str()) == 0 ?
                "service module present for this build" : "service module present from another path",
                ERROR_SUCCESS, pid, session);
        }
    } while (Module32NextW(modules, &entry));
    error = GetLastError();
    CloseHandle(modules);
    if (error != ERROR_NO_MORE_FILES) {
        log.Write("Module32NextW", error, pid, session);
    } else if (!found) {
        log.Write("service module missing", ERROR_MOD_NOT_FOUND, pid, session);
    }
    return found;
}

std::wstring QueryProcessImagePath(DWORD pid) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) {
        return {};
    }
    wchar_t path[MAX_PATH] = {};
    DWORD size = MAX_PATH;
    std::wstring result;
    if (QueryFullProcessImageNameW(process, 0, path, &size)) {
        result = path;
    }
    CloseHandle(process);
    return result;
}

bool IsProcessRunning(DWORD pid) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) {
        return false;
    }
    DWORD exit_code = 0;
    const BOOL ok = GetExitCodeProcess(process, &exit_code);
    CloseHandle(process);
    return ok != FALSE && exit_code == STILL_ACTIVE;
}

// Detect whether the ImeService process already holds any copy of the hook
// DLL. Returns the loaded path and whether it is this build's payload.
bool InspectServiceHookState(DWORD pid, DWORD session,
                             const std::wstring& dll_path,
                             std::wstring& loaded_path, bool& is_this_build) {
    loaded_path.clear();
    is_this_build = false;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) {
        return false;
    }
    CloseHandle(process);

    HANDLE modules = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (modules == INVALID_HANDLE_VALUE) {
        return false;
    }
    MODULEENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    bool found = false;
    int found_count = 0;
    bool all_this_build = true;
    if (Module32FirstW(modules, &entry)) {
        do {
            if (_wcsicmp(entry.szModule, L"DoubaoTableHook.dll") == 0) {
                loaded_path = entry.szExePath;
                all_this_build = all_this_build &&
                    _wcsicmp(entry.szExePath, dll_path.c_str()) == 0;
                found = true;
                ++found_count;
            }
        } while (Module32NextW(modules, &entry));
    }
    CloseHandle(modules);
    is_this_build = found_count == 1 && all_this_build;
    if (found_count > 1) {
        loaded_path.clear();
    }
    return found;
}

HMODULE FindServiceModuleBase(DWORD pid) {
    HANDLE modules = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (modules == INVALID_HANDLE_VALUE) {
        return nullptr;
    }
    MODULEENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    HMODULE found = nullptr;
    if (Module32FirstW(modules, &entry)) {
        do {
            if (_wcsicmp(entry.szModule, L"DoubaoTableHook.dll") == 0) {
                found = reinterpret_cast<HMODULE>(entry.modBaseAddr);
                break;
            }
        } while (Module32NextW(modules, &entry));
    }
    CloseHandle(modules);
    return found;
}

HMODULE FindImeServiceExeBase(DWORD pid) {
    HANDLE modules = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (modules == INVALID_HANDLE_VALUE) {
        return nullptr;
    }
    MODULEENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    HMODULE found = nullptr;
    if (Module32FirstW(modules, &entry)) {
        do {
            if (_wcsicmp(entry.szModule, L"ImeService.exe") == 0) {
                found = reinterpret_cast<HMODULE>(entry.modBaseAddr);
                break;
            }
        } while (Module32NextW(modules, &entry));
    }
    CloseHandle(modules);
    return found;
}

bool ServiceHookSitePatched(DWORD pid, HMODULE module_base) {
    HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!process) {
        return false;
    }
    unsigned char first = 0;
    SIZE_T read = 0;
    const auto site = reinterpret_cast<const unsigned char*>(module_base) + 0x0101274b;
    const BOOL ok = ReadProcessMemory(process, site, &first, sizeof(first), &read);
    CloseHandle(process);
    return ok != FALSE && read == sizeof(first) && first == 0xe9;
}

// Old builds injected their client hook into GUI processes. Those copies
// outlive the loader and can keep stale RPC imports alive. Walk the session,
// find any other process holding DoubaoTableHook.dll, and ask that process to
// FreeLibrary it; its DllMain restores the RPC imports before detaching.
void UnloadStaleClientHooks(const LoaderLog& log, const std::wstring& current_dll) {
    DWORD session = 0;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &session)) {
        return;
    }
    HMODULE local_kernel32 = GetModuleHandleW(L"kernel32.dll");
    const auto local_free = reinterpret_cast<std::uintptr_t>(
        GetProcAddress(local_kernel32, "FreeLibrary"));
    if (!local_kernel32 || !local_free) {
        return;
    }
    const DWORD self = GetCurrentProcessId();
    HANDLE processes = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (processes == INVALID_HANDLE_VALUE) {
        return;
    }
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(processes, &entry)) {
        do {
            const DWORD pid = entry.th32ProcessID;
            if (pid == self || _wcsicmp(entry.szExeFile, L"ImeService.exe") == 0) {
                continue;
            }
            DWORD process_session = 0;
            if (!ProcessIdToSessionId(pid, &process_session) || process_session != session) {
                continue;
            }
            HANDLE process = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                                         PROCESS_VM_OPERATION | PROCESS_VM_READ, FALSE, pid);
            if (!process) {
                continue;
            }
            HANDLE modules = CreateToolhelp32Snapshot(
                TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
            if (modules == INVALID_HANDLE_VALUE) {
                CloseHandle(process);
                continue;
            }
            MODULEENTRY32W module{};
            module.dwSize = sizeof(module);
            HMODULE hook_base = nullptr;
            HMODULE kernel32_base = nullptr;
            std::wstring hook_path;
            if (Module32FirstW(modules, &module)) {
                do {
                    if (_wcsicmp(module.szModule, L"DoubaoTableHook.dll") == 0) {
                        hook_base = reinterpret_cast<HMODULE>(module.modBaseAddr);
                        hook_path = module.szExePath;
                    } else if (_wcsicmp(module.szModule, L"kernel32.dll") == 0) {
                        kernel32_base = reinterpret_cast<HMODULE>(module.modBaseAddr);
                    }
                } while (Module32NextW(modules, &module));
            }
            CloseHandle(modules);
            if (hook_base && kernel32_base &&
                (current_dll.empty() || _wcsicmp(hook_path.c_str(), current_dll.c_str()) != 0)) {
                const auto remote_free = reinterpret_cast<LPTHREAD_START_ROUTINE>(
                    reinterpret_cast<std::uintptr_t>(kernel32_base) +
                    (local_free - reinterpret_cast<std::uintptr_t>(local_kernel32)));
                HANDLE thread = CreateRemoteThread(process, nullptr, 0, remote_free,
                                                   hook_base, 0, nullptr);
                if (thread) {
                    WaitForSingleObject(thread, 2000);
                    CloseHandle(thread);
                    log.Write("stale client hook unloaded", ERROR_SUCCESS, pid, session);
                } else {
                    log.Write("CreateRemoteThread unload", GetLastError(), pid, session);
                }
            }
            CloseHandle(process);
        } while (Process32NextW(processes, &entry));
    }
    CloseHandle(processes);
}

DWORD InspectImeService(const LoaderLog& log, const std::wstring& dll_path) {
    DWORD session;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &session)) {
        log.Write("ProcessIdToSessionId loader", GetLastError());
        return 0;
    }
    HANDLE processes = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (processes == INVALID_HANDLE_VALUE) {
        log.Write("CreateToolhelp32Snapshot processes", GetLastError(), 0, session);
        return 0;
    }
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (!Process32FirstW(processes, &entry)) {
        log.Write("Process32FirstW", GetLastError(), 0, session);
        CloseHandle(processes);
        return 0;
    }
    DWORD found = 0;
    do {
        if (_wcsicmp(entry.szExeFile, L"ImeService.exe") != 0) {
            continue;
        }
        const DWORD pid = entry.th32ProcessID;
        DWORD service_session;
        if (!ProcessIdToSessionId(pid, &service_session)) {
            log.Write("ProcessIdToSessionId service", GetLastError(), pid, session);
        } else if (service_session == session) {
            found = pid;
            log.Write("ImeService discovered", ERROR_SUCCESS, pid, session);
            InspectServiceModules(log, pid, session, dll_path);
        }
    } while (Process32NextW(processes, &entry));
    const DWORD error = GetLastError();
    CloseHandle(processes);
    if (error != ERROR_NO_MORE_FILES) {
        log.Write("Process32NextW", error, 0, session);
    } else if (!found) {
        log.Write("ImeService missing in loader session", ERROR_NOT_FOUND, 0, session);
    }
    return found;
}

void InjectService(const LoaderLog& log, DWORD pid, DWORD session,
                   const std::wstring& dll_path, HMODULE local_module) {
    FARPROC local_initialize = GetProcAddress(local_module, "DoubaoTableInitialize");
    if (!local_initialize) {
        log.Write("GetProcAddress service initialize", GetLastError(), pid, session);
        return;
    }

    HANDLE process = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
        PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ, FALSE, pid);
    if (!process) {
        log.Write("OpenProcess service injection", GetLastError(), pid, session);
        return;
    }

    const SIZE_T bytes = (dll_path.size() + 1) * sizeof(wchar_t);
    void* remote_path = VirtualAllocEx(process, nullptr, bytes, MEM_RESERVE | MEM_COMMIT,
                                       PAGE_READWRITE);
    if (!remote_path) {
        log.Write("VirtualAllocEx service path", GetLastError(), pid, session);
        CloseHandle(process);
        return;
    }
    SIZE_T written = 0;
    if (!WriteProcessMemory(process, remote_path, dll_path.c_str(), bytes, &written) ||
        written != bytes) {
        log.Write("WriteProcessMemory service path", GetLastError(), pid, session);
        VirtualFreeEx(process, remote_path, 0, MEM_RELEASE);
        CloseHandle(process);
        return;
    }

    const auto load_library = reinterpret_cast<LPTHREAD_START_ROUTINE>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW"));
    HANDLE thread = CreateRemoteThread(process, nullptr, 0, load_library, remote_path, 0, nullptr);
    if (!thread) {
        log.Write("CreateRemoteThread LoadLibraryW", GetLastError(), pid, session);
        VirtualFreeEx(process, remote_path, 0, MEM_RELEASE);
        CloseHandle(process);
        return;
    }
    DWORD wait = WaitForSingleObject(thread, 6000);
    if (wait != WAIT_OBJECT_0) {
        log.Write("WaitForSingleObject LoadLibraryW", wait == WAIT_TIMEOUT ? WAIT_TIMEOUT : GetLastError(),
                  pid, session);
        CloseHandle(thread);
        VirtualFreeEx(process, remote_path, 0, MEM_RELEASE);
        CloseHandle(process);
        return;
    }
    DWORD load_result = 0;
    if (!GetExitCodeThread(thread, &load_result)) {
        log.Write("GetExitCodeThread LoadLibraryW", GetLastError(), pid, session);
    } else {
        log.Write("LoadLibraryW service", load_result == 0 ? ERROR_MOD_NOT_FOUND : ERROR_SUCCESS,
                  pid, session);
    }
    CloseHandle(thread);
    VirtualFreeEx(process, remote_path, 0, MEM_RELEASE);
    if (!load_result) {
        CloseHandle(process);
        return;
    }

    HMODULE remote_module = InspectServiceModules(log, pid, session, dll_path);
    if (!remote_module) {
        CloseHandle(process);
        return;
    }
    const auto offset = reinterpret_cast<std::uintptr_t>(local_initialize) -
                        reinterpret_cast<std::uintptr_t>(local_module);
    const auto remote_initialize = reinterpret_cast<LPTHREAD_START_ROUTINE>(
        reinterpret_cast<std::uintptr_t>(remote_module) + offset);
    thread = CreateRemoteThread(process, nullptr, 0, remote_initialize, nullptr, 0, nullptr);
    if (!thread) {
        log.Write("CreateRemoteThread service initialize", GetLastError(), pid, session);
        CloseHandle(process);
        return;
    }
    wait = WaitForSingleObject(thread, 6000);
    if (wait != WAIT_OBJECT_0) {
        log.Write("WaitForSingleObject service initialize",
                  wait == WAIT_TIMEOUT ? WAIT_TIMEOUT : GetLastError(), pid, session);
    } else {
        DWORD result = ERROR_GEN_FAILURE;
        if (!GetExitCodeThread(thread, &result)) {
            result = GetLastError();
            log.Write("GetExitCodeThread service initialize", result, pid, session);
        } else {
            log.Write("DoubaoTableInitialize", result, pid, session);
        }
    }
    CloseHandle(thread);
    CloseHandle(process);
}

class Controller {
public:
    bool Start(const LoaderLog& log) {
        owner_ = CreateMutexW(nullptr, FALSE, doubao_table::kLoaderMutex);
        if (!owner_) {
            log.Write("CreateMutexW control owner", GetLastError());
            return false;
        }
        const DWORD wait = WaitForSingleObject(owner_, 0);
        owns_mutex_ = wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED;
        if (!owns_mutex_) {
            log.Write("WaitForSingleObject control owner",
                      wait == WAIT_TIMEOUT ? ERROR_ALREADY_EXISTS : GetLastError());
            return false;
        }
        mapping_ = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0,
            sizeof(doubao_table::ControlState), doubao_table::kControlMapping);
        if (!mapping_) {
            log.Write("CreateFileMappingW control", GetLastError());
            return false;
        }
        auto* state = static_cast<doubao_table::ControlState*>(
            MapViewOfFile(mapping_, FILE_MAP_WRITE, 0, 0, sizeof(doubao_table::ControlState)));
        if (!state) {
            log.Write("MapViewOfFile control", GetLastError());
            return false;
        }
        InterlockedExchange(&state->enabled, 0);
        InterlockedExchange(&state->single_char, 0);
        InterlockedExchange(&state->insert_enabled, 1);
        InterlockedExchange(&state->translate_enabled, 0);
        InterlockedExchange(&state->track_raw, 0);
        InterlockedExchange(&state->alias_enabled, 1);
        InterlockedExchange(&state->skip_next, 0);
        InterlockedExchange(&state->active_seq, 0);
        InterlockedExchange(&state->cache_ready_seq, 0);
        InterlockedExchange(&state->candidate_ready_seq, 0);
        InterlockedExchange(&state->composition_active, 0);
        state->cache_code[0] = '\0';
        state->candidate_ready_code[0] = '\0';
        state_ = state;
        return true;
    }

    ~Controller() {
        if (state_) {
            UnmapViewOfFile(state_);
        }
        if (mapping_) {
            CloseHandle(mapping_);
        }
        if (owns_mutex_) {
            ReleaseMutex(owner_);
        }
        if (owner_) {
            CloseHandle(owner_);
        }
    }

    bool SetInsertEnabled(bool enabled) {
        return WithState([enabled](doubao_table::ControlState* state) {
            InterlockedExchange(&state->insert_enabled, enabled ? 1 : 0);
        });
    }

    bool SetSingleChar(bool enabled) {
        return WithState([enabled](doubao_table::ControlState* state) {
            InterlockedExchange(&state->single_char, enabled ? 1 : 0);
        });
    }

    bool SetSkipNext() {
        return WithState([](doubao_table::ControlState* state) {
            InterlockedExchange(&state->skip_next, 1);
        });
    }

    LONG SetRawKeys(const std::string& keys) {
        LONG sequence = 0;
        WithState([&](doubao_table::ControlState* state) {
            const std::size_t length = keys.size() < 63 ? keys.size() : 63;
            std::memcpy(state->raw_keys, keys.data(), length);
            state->raw_keys[length] = '\0';
            sequence = InterlockedIncrement(&state->raw_seq);
            InterlockedExchange(&state->raw_len, static_cast<LONG>(length));
            InterlockedExchange(&state->active_seq, sequence);
        });
        return sequence;
    }

    LONG CacheReadySeq() {
        LONG value = 0;
        WithState([&](doubao_table::ControlState* state) {
            value = InterlockedCompareExchange(&state->cache_ready_seq, 0, 0);
        });
        return value;
    }

    LONG RawSeq() {
        LONG value = 0;
        WithState([&](doubao_table::ControlState* state) {
            value = InterlockedCompareExchange(&state->raw_seq, 0, 0);
        });
        return value;
    }

    LONG ServiceCalls() {
        LONG value = 0;
        WithState([&](doubao_table::ControlState* state) {
            value = InterlockedCompareExchange(&state->service_calls, 0, 0);
        });
        return value;
    }

    LONG ServiceInserts() {
        LONG value = 0;
        WithState([&](doubao_table::ControlState* state) {
            value = InterlockedCompareExchange(&state->service_inserts, 0, 0);
        });
        return value;
    }

    LONG LastCallMs() {
        LONG value = 0;
        WithState([&](doubao_table::ControlState* state) {
            value = InterlockedCompareExchange(&state->last_call_ms, 0, 0);
        });
        return value;
    }

    LONG LastInsertMs() {
        LONG value = 0;
        WithState([&](doubao_table::ControlState* state) {
            value = InterlockedCompareExchange(&state->last_insert_ms, 0, 0);
        });
        return value;
    }

    LONG CandidateReadySeq() {
        LONG value = 0;
        WithState([&](doubao_table::ControlState* state) {
            value = InterlockedCompareExchange(&state->candidate_ready_seq, 0, 0);
        });
        return value;
    }

    std::string CandidateReadyCode() {
        std::string value;
        WithState([&](doubao_table::ControlState* state) {
            value = state->candidate_ready_code;
        });
        return value;
    }

    bool CompositionActive() {
        bool value = false;
        WithState([&](doubao_table::ControlState* state) {
            value = InterlockedCompareExchange(&state->composition_active, 0, 0) != 0;
        });
        return value;
    }

    std::string CacheCode() {
        std::string value;
        WithState([&](doubao_table::ControlState* state) {
            value = state->cache_code;
        });
        return value;
    }

    void SetForegroundPid(DWORD pid) {
        WithState([&](doubao_table::ControlState* state) {
            InterlockedExchange(&state->foreground_pid, static_cast<LONG>(pid));
        });
    }

    bool ReadFlags(bool& single_char, bool& disabled) {
        bool ok = false;
        WithState([&](doubao_table::ControlState* state) {
            single_char = InterlockedCompareExchange(&state->single_char, 0, 0) != 0;
            disabled = InterlockedCompareExchange(&state->insert_enabled, 0, 0) == 0;
            ok = true;
        });
        return ok;
    }

private:
    template <typename Fn>
    bool WithState(Fn fn) {
        if (state_) {
            fn(state_);
            return true;
        }
        HANDLE mapping = OpenFileMappingW(FILE_MAP_WRITE, FALSE, doubao_table::kControlMapping);
        if (!mapping) {
            return false;
        }
        auto* state = static_cast<doubao_table::ControlState*>(
            MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, sizeof(doubao_table::ControlState)));
        CloseHandle(mapping);
        if (!state) {
            return false;
        }
        fn(state);
        UnmapViewOfFile(state);
        return true;
    }

    HANDLE owner_ = nullptr;
    HANDLE mapping_ = nullptr;
    doubao_table::ControlState* state_ = nullptr;
    bool owns_mutex_ = false;
};

constexpr UINT kTrayCallback = WM_APP + 1;
constexpr UINT kSelectionMessage = WM_APP + 2;
constexpr UINT kPageMessage = WM_APP + 3;
constexpr UINT_PTR kServiceTimer = 1;
constexpr UINT kMenuAutoStart = 1001;
constexpr UINT kMenuSingleChar = 1002;
constexpr UINT kMenuDisable = 1003;
constexpr UINT kMenuExit = 1004;
constexpr wchar_t kSettingsKey[] = L"Software\\DoubaoTableHook";
constexpr wchar_t kRunKey[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t kRunValue[] = L"DoubaoTableHook";

HHOOK g_keyboard_hook = nullptr;
HMODULE g_local_module = nullptr;
HWND g_tray_window = nullptr;
NOTIFYICONDATAW g_tray_icon{};
Controller* g_controller = nullptr;
doubao_table::CodeTable g_code_table;
bool g_code_table_loaded = false;
std::wstring g_exe_path;
std::wstring g_dll_path;
DWORD g_injected_pid = 0;
std::mutex g_inject_mutex;
std::atomic<bool> g_service_watch_stop{false};
bool g_native_selection = false;
bool g_diag_enabled = false;
std::wstring g_diag_path;
unsigned int g_diag_writes = 0;

void Diag(const char* format, ...) {
    if (!g_diag_enabled || g_diag_path.empty()) {
        return;
    }
    if ((g_diag_writes++ % 256) == 0) {
        WIN32_FILE_ATTRIBUTE_DATA attributes{};
        if (GetFileAttributesExW(g_diag_path.c_str(), GetFileExInfoStandard, &attributes) &&
            attributes.nFileSizeHigh == 0 && attributes.nFileSizeLow > 4u * 1024u * 1024u) {
            MoveFileExW(g_diag_path.c_str(), (g_diag_path + L".1").c_str(),
                        MOVEFILE_REPLACE_EXISTING);
        }
    }
    SYSTEMTIME now{};
    GetLocalTime(&now);
    char line[1024];
    int used = std::snprintf(line, sizeof(line), "%04d-%02d-%02d %02d:%02d:%02d.%03d [%lu] ",
                             now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute,
                             now.wSecond, now.wMilliseconds, GetCurrentProcessId());
    if (used < 0 || used >= static_cast<int>(sizeof(line))) {
        return;
    }
    va_list args;
    va_start(args, format);
    std::vsnprintf(line + used, sizeof(line) - used, format, args);
    va_end(args);
    const std::size_t length = std::strlen(line);
    HANDLE file = CreateFileW(g_diag_path.c_str(), FILE_APPEND_DATA,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(file, line, static_cast<DWORD>(length), &written, nullptr);
        WriteFile(file, "\r\n", 2, &written, nullptr);
        CloseHandle(file);
    }
}

bool ServiceUsesNativeSelection();
DWORD FindImeServicePid();

struct RawWindowState {
    HWND window = nullptr;
    char keys[64]{};
    std::size_t length = 0;
    LONG sequence = 0;
};

RawWindowState g_raw_windows[64];
std::size_t g_raw_window_count = 0;
HWND g_raw_foreground = nullptr;
WORD g_pending_selection_key = 0;
WORD g_suppress_selection_up = 0;
WORD g_pending_page_key = 0;
WORD g_suppress_page_up = 0;
bool g_selection_pending = false;
bool g_uppercase_suppressed = false;
bool g_injecting_selection = false;
bool g_injecting_key = false;
WORD g_alias_down_physical = 0;
WORD g_alias_down_mapped = 0;
bool g_alias_down_active = false;
// Doubao's own ImeService only builds candidates when it is really composing.
// The service stamps `candidate_ready_seq`/`candidate_ready_code` for every
// candidate build, so tracking that stamp here is a far more reliable
// "composing" signal than composition_active (ImmGetCompositionStringW stays
// empty for the TSF-based doubao build).
LONG g_candidate_seen_seq = 0;
ULONGLONG g_candidate_seen_tick = 0;
// A shift press that never carried a letter. Doubao keeps its own TSF
// composition alive across such a press, so the raw buffer and the engine
// drift apart unless we close the composition ourselves on release.
bool g_shift_only_down = false;
std::vector<HHOOK> g_client_hooks;
std::vector<DWORD> g_client_hook_threads;

void EnsureClientHookForForeground() {
    if (!g_local_module) {
        return;
    }
    const HWND foreground = GetForegroundWindow();
    if (!foreground) {
        return;
    }
    DWORD pid = 0;
    const DWORD thread = GetWindowThreadProcessId(foreground, &pid);
    if (!thread || pid == GetCurrentProcessId() || pid == FindImeServicePid()) {
        return;
    }
    for (const DWORD existing : g_client_hook_threads) {
        if (existing == thread) {
            return;
        }
    }
    const auto proc = reinterpret_cast<HOOKPROC>(
        GetProcAddress(g_local_module, "DoubaoTableHookProc"));
    if (!proc) {
        return;
    }
    HHOOK hook = SetWindowsHookExW(WH_GETMESSAGE, proc, g_local_module, thread);
    if (hook) {
        g_client_hooks.push_back(hook);
        g_client_hook_threads.push_back(thread);
        LoaderLog(ModuleDirectory()).Write("client hook installed", ERROR_SUCCESS, pid, 0);
    } else {
        LoaderLog(ModuleDirectory()).Write("client hook install failed", GetLastError(), pid, 0);
    }
}

RawWindowState* RawStateFor(HWND window) {
    for (std::size_t index = 0; index < g_raw_window_count; ++index) {
        if (g_raw_windows[index].window == window) {
            return &g_raw_windows[index];
        }
    }
    if (g_raw_window_count >= ARRAYSIZE(g_raw_windows)) {
        g_raw_window_count = 0;
    }
    auto& state = g_raw_windows[g_raw_window_count++];
    state.window = window;
    state.length = 0;
    state.keys[0] = '\0';
    return &state;
}

void PublishRaw(RawWindowState& state) {
    if (g_controller) {
        state.sequence = g_controller->SetRawKeys(std::string(state.keys, state.length));
    }
}

void PollCandidateReady() {
    if (!g_controller) {
        return;
    }
    const LONG seq = g_controller->CandidateReadySeq();
    if (seq != g_candidate_seen_seq) {
        g_candidate_seen_seq = seq;
        g_candidate_seen_tick = GetTickCount64();
    }
}

// True only when doubao's ImeService has actually consumed this exact raw
// buffer (it built a candidate list for it just now). In plain text editing
// the letters never reach the engine, so nothing is stamped and the alias
// mapping must stay completely out of the way.
bool DoubaoVerifiedRaw(const RawWindowState& state, DWORD wait_ms) {
    if (!g_controller || state.length == 0) {
        return false;
    }
    const std::string code(state.keys, state.length);
    const ULONGLONG deadline = GetTickCount64() + wait_ms;
    for (;;) {
        PollCandidateReady();
        if (g_candidate_seen_seq >= state.sequence &&
            g_controller->CandidateReadyCode() == code &&
            GetTickCount64() - g_candidate_seen_tick <= 1500) {
            return true;
        }
        if (GetTickCount64() >= deadline) {
            return false;
        }
        Sleep(3);
    }
}

void SendVirtualKey(WORD key, bool up);

HWND FocusedControl() {
    GUITHREADINFO info{};
    info.cbSize = sizeof(info);
    const HWND foreground = GetForegroundWindow();
    const DWORD thread = foreground ? GetWindowThreadProcessId(foreground, nullptr) : 0;
    if (thread && GetGUIThreadInfo(thread, &info) && info.hwndFocus) {
        return info.hwndFocus;
    }
    return foreground;
}

// Shift should flush whatever code is pending as plain English instead of
// leaving it stuck inside doubao's composition. Esc closes the composition
// (the IME consumes it), then the raw letters are posted straight to the
// focused control so they never come back through the input method.
void FlushRawAsLiteral(RawWindowState& state) {
    const std::string text(state.keys, state.length);
    g_injecting_key = true;
    SendVirtualKey(VK_ESCAPE, false);
    SendVirtualKey(VK_ESCAPE, true);
    g_injecting_key = false;
    Sleep(15);
    const HWND target = FocusedControl();
    if (target && !text.empty()) {
        for (char ch : text) {
            SendMessageW(target, WM_CHAR, static_cast<WPARAM>(ch), 0);
        }
    }
    Sleep(5);
    state.length = 0;
    state.keys[0] = '\0';
    PublishRaw(state);
}

bool ProbeChineseInputNow(HWND window) {
    // Doubao is a TSF input method and many hosts are Chromium/Electron windows
    // where the legacy default IME window does not exist. Asking only that
    // window made a Chinese session look like English: the raw buffer was
    // cleared on every key and the service then reported no_raw, so the table
    // block vanished without any hook actually going missing.
    HIMC context = ImmGetContext(window);
    if (context) {
        DWORD conversion = 0;
        DWORD sentence = 0;
        const BOOL queried = ImmGetConversionStatus(context, &conversion, &sentence);
        ImmReleaseContext(window, context);
        // Same trap as the default IME window below: doubao is a TSF input
        // method and does not keep the legacy IMM conversion status up to
        // date. A real window (notepad, an edit control, a classic dialog)
        // always hands back a context, and it answered alphanumeric while
        // doubao was plainly composing Chinese — which emptied the code
        // buffer on every letter. Only an explicit native bit counts as
        // evidence of Chinese; its absence is not evidence of English, so
        // fall through to the layout check.
        if (queried && (conversion & IME_CMODE_NATIVE) != 0) {
            return true;
        }
    }
    const HWND ime_window = ImmGetDefaultIMEWnd(window);
    if (ime_window) {
        DWORD_PTR conversion = 0;
        const LRESULT result = SendMessageTimeoutW(
            ime_window, WM_IME_CONTROL, 0x0001, 0,
            SMTO_ABORTIFHUNG, 60, &conversion);
        // Doubao is a TSF input method. Its legacy default IME window answers
        // this query with IME_CMODE_ALPHANUMERIC (conversion == 1, no native
        // bit) even while it is composing Chinese, so trusting that answer
        // cleared the code buffer on every keystroke inside QQ and the table
        // block vanished with the hook still installed. A positive native bit
        // is proof of Chinese; its absence is not proof of English, so fall
        // through to the keyboard layout instead.
        if (result != 0 && (conversion & IME_CMODE_NATIVE) != 0) {
            return true;
        }
    }
    // Neither path answered: on a pure Chromium/Electron host (doubao's own
    // client, Chrome, QQ NT) there is no IMM context at all, and treating that
    // silence as "english" emptied the code buffer on every key. The thread's
    // keyboard layout still separates a Chinese layout from a foreign one,
    // so use it; if even that is inconclusive keep the buffered code, because
    // dropping it silently is exactly the failure we are fixing.
    const DWORD thread = GetWindowThreadProcessId(window, nullptr);
    const HKL layout = thread ? GetKeyboardLayout(thread) : nullptr;
    const WORD language = layout ? PRIMARYLANGID(LOWORD(layout)) : 0;
    if (language == 0x04) {
        return true;
    }
    if (language == 0x09 || language == 0x11 || language == 0x12 || language == 0x13) {
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Input method state.
// The keyboard hook carries every keystroke of every application, so it must
// stay cheap, but it also cannot work from a stale answer: a wrong "english"
// verdict quietly clears the code buffer, the service then reports no_raw and
// the simple-he block disappears until something else refreshes the state.
// The query therefore stays on this thread (the one that produced reliable
// answers before), runs only when the answer can actually matter (a code is
// buffered, or a letter is starting one), and is memoized for 80 ms per
// window. Keys that can flip the state mark the memo dirty so the next letter
// asks the real window instead of trusting what was seen before the switch.
std::atomic<bool> g_ime_state_dirty{true};
HWND g_ime_cache_window = nullptr;
ULONGLONG g_ime_cache_tick = 0;
bool g_ime_cache_value = true;

bool IsChineseInputActive(HWND window) {
    const ULONGLONG now = GetTickCount64();
    const bool dirty = g_ime_state_dirty.exchange(false, std::memory_order_acq_rel);
    if (!dirty && window == g_ime_cache_window && now - g_ime_cache_tick < 80) {
        return g_ime_cache_value;
    }
    const bool chinese = ProbeChineseInputNow(window);
    g_ime_cache_window = window;
    g_ime_cache_tick = GetTickCount64();
    g_ime_cache_value = chinese;
    return chinese;
}


bool HasActiveComposition(HWND window) {
    (void)window;
    return g_controller && g_controller->CompositionActive();
}

void SendVirtualKey(WORD key, bool up) {
    INPUT input{};
    input.type = INPUT_KEYBOARD;
    input.ki.wVk = key;
    input.ki.dwFlags = up ? KEYEVENTF_KEYUP : 0;
    SendInput(1, &input, sizeof(input));
}

void SendUnicodeText(const std::string& text) {
    const int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                           text.data(), static_cast<int>(text.size()),
                                           nullptr, 0);
    if (needed <= 0) {
        return;
    }
    std::wstring wide(static_cast<std::size_t>(needed), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
                            static_cast<int>(text.size()), wide.data(), needed) != needed) {
        return;
    }
    for (const wchar_t character : wide) {
        INPUT input{};
        input.type = INPUT_KEYBOARD;
        input.ki.wScan = character;
        input.ki.dwFlags = KEYEVENTF_UNICODE;
        SendInput(1, &input, sizeof(input));
        input.ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
        SendInput(1, &input, sizeof(input));
    }
}

bool TryDirectSimpleSelection(RawWindowState& state, WORD key) {
    if (!g_code_table_loaded || state.length == 0 || state.length > 3) {
        return false;
    }
    const std::string code(state.keys, state.length);
    const auto matches = g_code_table.Matches(code, 3);
    const std::size_t index = key == VK_OEM_1 ? 1 : 2;
    if (matches.size() <= index) {
        return false;
    }
    g_injecting_selection = true;
    SendVirtualKey(VK_ESCAPE, false);
    SendVirtualKey(VK_ESCAPE, true);
    Sleep(15);
    SendUnicodeText(matches[index]);
    g_injecting_selection = false;
    state.length = 0;
    state.keys[0] = '\0';
    PublishRaw(state);
    g_suppress_selection_up = key;
    g_pending_selection_key = 0;
    Diag("direct selection code=%s index=%zu text=%s", code.c_str(), index,
         matches[index].c_str());
    return true;
}

LRESULT CALLBACK LowLevelKeyboardProc(int code, WPARAM type, LPARAM data) {
    if (code >= 0) {
        const auto* event = reinterpret_cast<const KBDLLHOOKSTRUCT*>(data);
        const HWND foreground = GetForegroundWindow();
        if (foreground != g_raw_foreground) {
            g_raw_foreground = foreground;
            EnsureClientHookForForeground();
            g_alias_down_active = false;
            g_alias_down_physical = 0;
            g_alias_down_mapped = 0;
            DWORD foreground_pid = 0;
            const DWORD foreground_thread = GetWindowThreadProcessId(foreground, &foreground_pid);
            if (g_controller) {
                g_controller->SetForegroundPid(foreground_pid);
            }
            PublishRaw(*RawStateFor(foreground));
        }
        auto& state = *RawStateFor(foreground);
        const bool down = type == WM_KEYDOWN || type == WM_SYSKEYDOWN;
        const bool up = type == WM_KEYUP || type == WM_SYSKEYUP;
        if (g_injecting_selection) {
            return CallNextHookEx(nullptr, code, type, data);
        }
        if (g_injecting_key) {
            return CallNextHookEx(nullptr, code, type, data);
        }
        // Keys that can flip the input method state: mark the cache stale so
        // the next query asks the real window instead of trusting what was
        // seen before the switch.
        if (up && (event->vkCode == VK_SHIFT || event->vkCode == VK_LSHIFT ||
                   event->vkCode == VK_RSHIFT || event->vkCode == VK_CONTROL ||
                   event->vkCode == VK_LCONTROL || event->vkCode == VK_RCONTROL ||
                   event->vkCode == VK_SPACE || event->vkCode == VK_CAPITAL)) {
            g_ime_state_dirty.store(true, std::memory_order_release);
        }
        // Only ask the window when the answer can change what happens to this
        // keystroke: a buffered code may have to be dropped, or a letter may
        // start a new one. Everything else reuses the last real answer.
        const bool letter_candidate = event->vkCode >= 'A' && event->vkCode <= 'Z';
        const bool state_matters = state.length != 0 ||
            (letter_candidate && down &&
             (GetAsyncKeyState(VK_CONTROL) & 0x8000) == 0 &&
             (GetAsyncKeyState(VK_MENU) & 0x8000) == 0 &&
             (GetAsyncKeyState(VK_SHIFT) & 0x8000) == 0 &&
             (GetKeyState(VK_CAPITAL) & 1) == 0);
        const bool chinese_input = state_matters ? IsChineseInputActive(foreground)
                                                 : g_ime_cache_value;
        const bool active_composition = HasActiveComposition(foreground);
        if (!chinese_input) {
            g_alias_down_active = false;
            g_alias_down_physical = 0;
            g_alias_down_mapped = 0;
            g_selection_pending = false;
            g_uppercase_suppressed = false;
            if (state.length != 0) {
                state.length = 0;
                state.keys[0] = '\0';
                PublishRaw(state);
            }
            return CallNextHookEx(nullptr, code, type, data);
        }
        const bool modifier_key = event->vkCode == VK_SHIFT ||
            event->vkCode == VK_LSHIFT || event->vkCode == VK_RSHIFT ||
            event->vkCode == VK_CONTROL || event->vkCode == VK_LCONTROL ||
            event->vkCode == VK_RCONTROL || event->vkCode == VK_MENU ||
            event->vkCode == VK_LMENU || event->vkCode == VK_RMENU ||
            event->vkCode == VK_CAPITAL;
        if (modifier_key && g_alias_down_active) {
            g_injecting_key = true;
            SendVirtualKey(g_alias_down_mapped, true);
            g_injecting_key = false;
            g_alias_down_active = false;
            g_alias_down_physical = 0;
            g_alias_down_mapped = 0;
        }
        // CapsLock makes doubao emit literal uppercase text, so any pending
        // code must be dropped. A bare Shift press does not end doubao's own
        // TSF composition; dropping the raw buffer there left the engine with
        // a stale "x" that swallowed the next letter (x, shift, shift, a
        // became the "xa" code). Keep the buffer until Shift is released
        // without a letter and close doubao's composition explicitly.
        const bool shift_key = event->vkCode == VK_SHIFT ||
            event->vkCode == VK_LSHIFT || event->vkCode == VK_RSHIFT;
        if (down && event->vkCode == VK_CAPITAL) {
            g_uppercase_suppressed = true;
            if (state.length != 0) {
                state.length = 0;
                state.keys[0] = '\0';
                PublishRaw(state);
            }
        }
        if (down && shift_key) {
            g_shift_only_down = true;
            // Doubao keeps its composition alive across a bare Shift, so a
            // pending code is flushed as plain English. Only do that when a
            // composition is actually open: while doubao sits in its own
            // English mode the letters already reached the control as literal
            // text, and replaying them here duplicated the word (".apk" became
            // ".apkapk" after the Shift back to Chinese).
            if (state.length != 0) {
                if (active_composition) {
                    Diag("shift flush raw=%s",
                         std::string(state.keys, state.length).c_str());
                    FlushRawAsLiteral(state);
                } else {
                    Diag("shift drop literal raw=%s",
                         std::string(state.keys, state.length).c_str());
                    state.length = 0;
                    state.keys[0] = '\0';
                    PublishRaw(state);
                }
            }
        } else if (up && shift_key) {
            g_shift_only_down = false;
        }
        if (g_alias_down_active && event->vkCode == g_alias_down_physical) {
            if (up) {
                g_injecting_key = true;
                SendVirtualKey(g_alias_down_mapped, true);
                g_injecting_key = false;
                g_alias_down_active = false;
                g_alias_down_physical = 0;
                g_alias_down_mapped = 0;
                return 1;
            }
            if (down) {
                g_injecting_key = true;
                SendVirtualKey(g_alias_down_mapped, false);
                g_injecting_key = false;
                return 1;
            }
        }
        const bool letter = event->vkCode >= 'A' && event->vkCode <= 'Z';
        if (down && letter) {
            // Shift carried a letter, so its release must not close the
            // composition.
            g_shift_only_down = false;
        }
        const bool modifier = (GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0 ||
                              (GetAsyncKeyState(VK_MENU) & 0x8000) != 0 ||
                              (GetAsyncKeyState(VK_LWIN) & 0x8000) != 0 ||
                              (GetAsyncKeyState(VK_RWIN) & 0x8000) != 0;
        const bool shift = (GetAsyncKeyState(VK_SHIFT) & 0x8000) != 0;
        // With CapsLock on, doubao inserts literal uppercase text instead of
        // composing pinyin. Those letters must never join the simple-he code:
        // otherwise "GB" followed by "l" becomes "gbl" and commits 改变了.
        // Shift is different: doubao still composes those letters, so they
        // stay in the raw buffer.
        const bool caps = (GetKeyState(VK_CAPITAL) & 1) != 0;
        if (down && state.length != 0 && !modifier && !shift &&
            (event->vkCode == VK_OEM_1 || event->vkCode == VK_OEM_7) &&
            TryDirectSimpleSelection(state, static_cast<WORD>(event->vkCode))) {
            return 1;
        }
        Diag("key vk=%u down=%d up=%d caps=%d shift=%d chinese=%d comp=%d raw=%s",
             event->vkCode, down ? 1 : 0, up ? 1 : 0, caps ? 1 : 0,
             shift ? 1 : 0, chinese_input ? 1 : 0, active_composition ? 1 : 0,
             state.keys);
        // The loader starts before ImeService on a cold boot, so the initial
        // version probe can run with no service to inspect. Re-check when a
        // selection key is actually used; otherwise the fallback ;/' -> 2/3
        // injection stays active on builds that already handle these keys.
        if (!g_native_selection && down && state.length != 0 && !modifier && !shift &&
            (event->vkCode == VK_OEM_1 || event->vkCode == VK_OEM_7)) {
            g_native_selection = ServiceUsesNativeSelection();
        }
        if (g_native_selection && down && state.length != 0 && !modifier && !shift &&
            (event->vkCode == VK_OEM_1 || event->vkCode == VK_OEM_7)) {
            g_selection_pending = true;
            // Doubao rebuilds the candidate list for this key. Keep the raw
            // code alive so the service can insert simple-he candidates into
            // that rebuilt list; ; would otherwise select from the native
            // list only (ql; picked an emoji instead of 强). The code is
            // cleared lazily when the next letter starts a new composition.
        }
        if (up && g_suppress_selection_up == event->vkCode) {
            const WORD key = g_pending_selection_key;
            g_pending_selection_key = 0;
            g_suppress_selection_up = 0;
            if (key) {
                g_injecting_selection = true;
                SendVirtualKey(key, false);
                SendVirtualKey(key, true);
                g_injecting_selection = false;
                Sleep(30);
            }
            return 1;
        }
        if (up && g_suppress_page_up == event->vkCode) {
            g_suppress_page_up = 0;
            return 1;
        }
        // Tab is a page-turn key while a composition is active. Doubao's
        // native next-page key is '='; inject it and swallow the Tab so the
        // host edit control does not move focus.
        if (down && event->vkCode == VK_TAB && !modifier && !shift &&
            state.length != 0 && chinese_input) {
            g_pending_page_key = VK_OEM_PLUS;
            g_suppress_page_up = VK_TAB;
            if (g_tray_window && PostMessageW(g_tray_window, kPageMessage, 0, 0)) {
                return 1;
            }
            g_pending_page_key = 0;
            g_suppress_page_up = 0;
        }
        if (!g_native_selection && down && state.length != 0 && !modifier && !shift &&
            (event->vkCode == VK_OEM_1 || event->vkCode == VK_OEM_7) &&
            chinese_input) {
            if (g_suppress_selection_up == event->vkCode) {
                return 1;
            }
            g_pending_selection_key = event->vkCode == VK_OEM_1 ? '2' : '3';
            g_suppress_selection_up = static_cast<WORD>(event->vkCode);
            LoaderLog(ModuleDirectory()).Write("selection intercept", event->vkCode);
            state.length = 0;
            state.keys[0] = '\0';
            PublishRaw(state);
            g_selection_pending = true;
            return 1;
        }
        bool changed = false;
        // Commit keys clear the raw buffer on key DOWN after the service has
        // acknowledged the current candidate block. Clearing on key UP let a
        // fast following letter join the previous code (j;w became jw).
        const bool commit_down = down &&
            (event->vkCode == VK_SPACE || event->vkCode == VK_RETURN ||
             (event->vkCode >= '1' && event->vkCode <= '9'));
        if (commit_down && state.length != 0) {
            state.length = 0;
            state.keys[0] = '\0';
            changed = true;
            g_selection_pending = false;
            g_uppercase_suppressed = false;
        } else if (down && letter && !modifier && shift) {
            g_uppercase_suppressed = true;
            if (state.length != 0) {
                state.length = 0;
                state.keys[0] = '\0';
                changed = true;
            }
        } else if (down && letter && !modifier && caps) {
            // Literal uppercase input: drop any pending code so the next
            // lowercase letter starts a fresh composition.
            if (state.length != 0) {
                state.length = 0;
                state.keys[0] = '\0';
                changed = true;
            }
            g_uppercase_suppressed = true;
        } else if (down && letter && !modifier && !g_uppercase_suppressed) {
            if (g_selection_pending) {
                g_selection_pending = false;
                state.length = 0;
                state.keys[0] = '\0';
            }
            if (state.length == 4 && g_controller) {
                // The fifth key is an auxiliary-code filter. Wait for the
                // service to finish caching the four-code native candidate
                // pool, otherwise fast typing reaches BuildMatches before
                // the cache exists and only local simple-he words survive.
                const std::string base_code(state.keys, state.length);
                const std::string cache_code = doubao_table::MapAliasCode(base_code);
                for (int attempt = 0; attempt < 20; ++attempt) {
                    if (g_controller->CacheReadySeq() >= state.sequence &&
                        g_controller->CacheCode() == cache_code) {
                        break;
                    }
                    Sleep(10);
                }
            }
            if (state.length < 63) {
                const char input = static_cast<char>(event->vkCode - 'A' + 'a');
                char mapped = input;
                const std::size_t next_length = state.length + 1;
                if (next_length <= 8 && (next_length % 2) == 0 && state.length != 0) {
                    const char candidate =
                        doubao_table::AliasSecond(state.keys[state.length - 1], input);
                    // Remap only while doubao is demonstrably composing this
                    // code. In plain text editing the engine never sees the
                    // letters, so x followed by o must stay o.
                    if (candidate != input) {
                        const bool verified = active_composition ||
                            DoubaoVerifiedRaw(state, 0);
                        Diag("alias check in=%c cand=%c ok=%d comp=%d seen=%ld "
                             "rawseq=%ld readycode=%s raw=%s",
                             input, candidate, verified ? 1 : 0,
                             active_composition ? 1 : 0, g_candidate_seen_seq,
                             state.sequence,
                             g_controller ? g_controller->CandidateReadyCode().c_str() : "",
                             std::string(state.keys, state.length).c_str());
                        if (verified) {
                            mapped = candidate;
                        }
                    }
                }
                // Keep the user's raw keystroke here. The service maps alias
                // pairs when it looks the code up, so the simple-he block is
                // correct even when the key itself could not be remapped.
                state.keys[state.length++] = input;
                state.keys[state.length] = '\0';
                changed = true;
                if (mapped != input) {
                    g_alias_down_physical = event->vkCode;
                    g_alias_down_mapped = static_cast<WORD>(mapped - 'a' + 'A');
                    g_alias_down_active = true;
                    g_injecting_key = true;
                    SendVirtualKey(g_alias_down_mapped, false);
                    g_injecting_key = false;
                    PublishRaw(state);
                    return 1;
                }
            }
        } else if (down && event->vkCode == VK_BACK && state.length != 0) {
            --state.length;
            state.keys[state.length] = '\0';
            changed = true;
            g_uppercase_suppressed = false;
        } else if (down && event->vkCode == VK_ESCAPE) {
            g_uppercase_suppressed = false;
            g_selection_pending = false;
        } else if (up && !letter && event->vkCode != VK_BACK && state.length != 0) {
            // Page turning and caret movement do not end the composition.
            // Clearing here made Tab wipe the raw code, so the service hook
            // skipped re-inserting simple-he candidates on the rebuilt page.
            // Lock keys and page/caret keys do not end a composition. They
            // used to clear the raw code here, so a quick double CapsLock
            // wiped the simple-he buffer exactly like the earlier Tab bug.
            const bool navigation = event->vkCode == VK_TAB ||
                event->vkCode == VK_CAPITAL ||
                event->vkCode == VK_NUMLOCK || event->vkCode == VK_SCROLL ||
                event->vkCode == VK_LEFT || event->vkCode == VK_RIGHT ||
                event->vkCode == VK_UP || event->vkCode == VK_DOWN ||
                event->vkCode == VK_PRIOR || event->vkCode == VK_NEXT ||
                event->vkCode == VK_HOME || event->vkCode == VK_END ||
                event->vkCode == VK_OEM_PLUS;
            const bool bare_modifier = event->vkCode == VK_CONTROL ||
                event->vkCode == VK_MENU || event->vkCode == VK_LWIN ||
                event->vkCode == VK_RWIN || event->vkCode == VK_LCONTROL ||
                event->vkCode == VK_RCONTROL || event->vkCode == VK_LMENU ||
                event->vkCode == VK_RMENU || event->vkCode == VK_SHIFT ||
                event->vkCode == VK_LSHIFT || event->vkCode == VK_RSHIFT;
            // These keys already cleared the old code on key DOWN. A fast next
            // letter may already be in the buffer by the time their UP arrives;
            // clearing again would swallow that letter (d space u -> u lost).
            const bool commit_key = event->vkCode == VK_SPACE ||
                event->vkCode == VK_RETURN ||
                (event->vkCode >= '1' && event->vkCode <= '9') ||
                event->vkCode == VK_OEM_1 || event->vkCode == VK_OEM_7;
            if (!navigation && !bare_modifier && !commit_key) {
                state.length = 0;
                state.keys[0] = '\0';
                changed = true;
            }
        }
        if (changed) {
            PublishRaw(state);
        }
    }
    return CallNextHookEx(nullptr, code, type, data);
}

std::wstring ExecutablePath() {
    wchar_t path[MAX_PATH];
    const DWORD length = GetModuleFileNameW(nullptr, path, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) {
        return {};
    }
    return std::wstring(path, length);
}

bool IsAdministrator() {
    BOOL admin = FALSE;
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    PSID sid = nullptr;
    if (AllocateAndInitializeSid(&authority, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &sid)) {
        CheckTokenMembership(nullptr, sid, &admin);
        FreeSid(sid);
    }
    return admin != FALSE;
}

DWORD FindImeServicePid() {
    DWORD session = 0;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &session)) {
        return 0;
    }
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        return 0;
    }
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    DWORD found = 0;
    if (Process32FirstW(snapshot, &entry)) {
        do {
            if (_wcsicmp(entry.szExeFile, L"ImeService.exe") != 0) {
                continue;
            }
            DWORD service_session = 0;
            if (ProcessIdToSessionId(entry.th32ProcessID, &service_session) &&
                service_session == session) {
                found = entry.th32ProcessID;
                break;
            }
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return found;
}

bool ServiceUsesNativeSelection() {
    const DWORD pid = FindImeServicePid();
    if (!pid) {
        return false;
    }
    const std::wstring path = QueryProcessImagePath(pid);
    if (path.empty()) {
        return false;
    }
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    unsigned char header[1024]{};
    DWORD read = 0;
    const BOOL ok = ReadFile(file, header, sizeof(header), &read, nullptr);
    CloseHandle(file);
    if (!ok || read < sizeof(IMAGE_DOS_HEADER)) {
        return false;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(header);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE ||
        static_cast<LONG>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > static_cast<LONG>(read)) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(header + dos->e_lfanew);
    return nt->FileHeader.TimeDateStamp == 0x6b0174c1 &&
           nt->OptionalHeader.SizeOfImage == 0x02092000;
}

void TerminateStaleLoaders(const LoaderLog& log) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        log.Write("CreateToolhelp32Snapshot stale loaders", GetLastError());
        return;
    }
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    const DWORD current_pid = GetCurrentProcessId();
    if (Process32FirstW(snapshot, &entry)) {
        do {
            if (entry.th32ProcessID == current_pid ||
                (_wcsicmp(entry.szExeFile, L"DoubaoTableHook.exe") != 0 &&
                 _wcsicmp(entry.szExeFile, L"DoubaoTableLoader.exe") != 0)) {
                continue;
            }
            HANDLE process = OpenProcess(PROCESS_TERMINATE, FALSE, entry.th32ProcessID);
            if (!process) {
                log.Write("OpenProcess stale loader", GetLastError(), entry.th32ProcessID);
                continue;
            }
            if (TerminateProcess(process, 0)) {
                log.Write("stale loader terminated", ERROR_SUCCESS, entry.th32ProcessID);
            } else {
                log.Write("TerminateProcess stale loader", GetLastError(), entry.th32ProcessID);
            }
            CloseHandle(process);
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    for (int attempt = 0; attempt < 20; ++attempt) {
        HANDLE probe = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (probe == INVALID_HANDLE_VALUE) {
            break;
        }
        bool running = false;
        PROCESSENTRY32W item{};
        item.dwSize = sizeof(item);
        if (Process32FirstW(probe, &item)) {
            do {
                if (item.th32ProcessID != current_pid &&
                    (_wcsicmp(item.szExeFile, L"DoubaoTableHook.exe") == 0 ||
                     _wcsicmp(item.szExeFile, L"DoubaoTableLoader.exe") == 0)) {
                    running = true;
                }
            } while (Process32NextW(probe, &item));
        }
        CloseHandle(probe);
        if (!running) {
            break;
        }
        Sleep(50);
    }
}

DWORD RecoverPollutedService(LoaderLog& log);

void AppendInjectLog(const std::wstring& directory, DWORD pid, ULONGLONG cost_ms, int ok,
                     LONG hook_result);

// Times one EnsureServiceInjected pass and records slow or repeatedly failing
// ones, so a respawn-induced recovery that takes tens of seconds can be traced
// instead of guessed. Failures are sampled so a long outage cannot flood the
// file.
struct ServiceInjectSpan {
    ULONGLONG start = GetTickCount64();
    DWORD pid = 0;
    ~ServiceInjectSpan() {
        static LONG failures = 0;
        const ULONGLONG cost = GetTickCount64() - start;
        if (!pid) {
            return;
        }
        const int ok = g_injected_pid == pid ? 1 : 0;
        if (cost > 1500 || (!ok && (InterlockedIncrement(&failures) % 8) == 0)) {
            LONG hook_result = 0;
            doubao_table::ControlView view;
            if (view) {
                hook_result = view.service_hook_result();
            }
            AppendInjectLog(ModuleDirectory(), pid, cost, ok, hook_result);
        }
    }
};

void EnsureServiceInjected() {
    std::lock_guard<std::mutex> guard(g_inject_mutex);
    ServiceInjectSpan span;
    LoaderLog log(ModuleDirectory());
    DWORD pid = FindImeServicePid();
    span.pid = pid;
    if (!pid) {
        g_injected_pid = 0;
        return;
    }
    if (pid == g_injected_pid) {
        HMODULE module = FindServiceModuleBase(pid);
        HMODULE exe = FindImeServiceExeBase(pid);
        if (module && exe &&
            (!g_native_selection || ServiceHookSitePatched(pid, exe))) {
            return;
        }
        g_injected_pid = 0;
    }
    DWORD session = 0;
    if (!ProcessIdToSessionId(pid, &session)) {
        return;
    }
    // Recover a polluted service (stale hook DLL already patched the call
    // site) before injecting, so this build's signature check succeeds.
    pid = RecoverPollutedService(log);
    if (!pid) {
        g_injected_pid = 0;
        return;
    }
    g_native_selection = ServiceUsesNativeSelection();
    log.Write("native selection", g_native_selection ? 0 : 1, pid, session);
    session = 0;
    if (!ProcessIdToSessionId(pid, &session)) {
        return;
    }
    InjectService(log, pid, session, g_dll_path, g_local_module);
    Diag("inject pid=%lu", pid);
    HMODULE module = FindServiceModuleBase(pid);
    HMODULE exe = FindImeServiceExeBase(pid);
    if (module && exe && (!g_native_selection || ServiceHookSitePatched(pid, exe))) {
        g_injected_pid = pid;
    } else {
        g_injected_pid = 0;
        log.Write("service health check failed", ERROR_INVALID_DATA, pid, session);
    }
}

// If the running ImeService is polluted by another copy of the hook DLL (for
// example a leftover from an earlier build), its in-memory candidate call site
// has already been patched by that copy, so this build's signature check fails
// and the hook never installs. Restarting ImeService reloads the engine from
// disk, restoring the pristine call site and dropping the stale module. This
// makes the loader self-healing: double-clicking the exe on a polluted machine
// recovers automatically instead of silently failing.
DWORD RecoverPollutedService(LoaderLog& log) {
    const DWORD pid = FindImeServicePid();
    if (!pid) {
        return 0;
    }
    DWORD session = 0;
    if (!ProcessIdToSessionId(pid, &session)) {
        return 0;
    }

    std::wstring loaded_path;
    bool is_this_build = false;
    if (!InspectServiceHookState(pid, session, g_dll_path, loaded_path, is_this_build)) {
        // No hook DLL loaded at all: clean service, nothing to recover.
        return pid;
    }
    if (is_this_build) {
        // This build's payload is already loaded; the call site is already
        // patched by our own copy. No recovery needed.
        return pid;
    }

    // A different copy of the hook is loaded: restart ImeService to clear it.
    log.Write("stale hook detected, restarting ImeService", ERROR_SUCCESS, pid, session);
    std::wstring service_path = QueryProcessImagePath(pid);
    if (service_path.empty()) {
        service_path = L"C:\\Program Files\\DoubaoIME\\versions\\v1.0.0.23\\ImeService.exe";
    }

    HANDLE process = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (!process) {
        log.Write("OpenProcess terminate", GetLastError(), pid, session);
        return pid;
    }
    TerminateProcess(process, 0);
    CloseHandle(process);

    for (int attempt = 0; attempt < 30 && IsProcessRunning(pid); ++attempt) {
        Sleep(200);
    }

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION info{};
    if (!CreateProcessW(service_path.c_str(), nullptr, nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &startup, &info)) {
        log.Write("CreateProcessW ImeService restart", GetLastError());
        return 0;
    }
    CloseHandle(info.hThread);
    CloseHandle(info.hProcess);

    for (int attempt = 0; attempt < 40; ++attempt) {
        Sleep(250);
        const DWORD new_pid = FindImeServicePid();
        if (!new_pid) {
            continue;
        }
        DWORD new_session = 0;
        if (!ProcessIdToSessionId(new_pid, &new_session) || new_session != session) {
            continue;
        }
        std::wstring probe_path;
        bool probe_build = false;
        if (!InspectServiceHookState(new_pid, new_session, g_dll_path, probe_path, probe_build)) {
            log.Write("service recovered clean", ERROR_SUCCESS, new_pid, new_session);
            return new_pid;
        }
    }
    return 0;
}

void RestartImeServiceForUnload(const LoaderLog& log) {
    const DWORD pid = FindImeServicePid();
    if (!pid) {
        return;
    }
    DWORD session = 0;
    if (!ProcessIdToSessionId(pid, &session)) {
        return;
    }
    const std::wstring service_path = QueryProcessImagePath(pid);
    HANDLE process = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (!process) {
        log.Write("OpenProcess unload service", GetLastError(), pid, session);
        return;
    }
    if (!TerminateProcess(process, 0)) {
        log.Write("TerminateProcess unload service", GetLastError(), pid, session);
        CloseHandle(process);
        return;
    }
    CloseHandle(process);
    for (int attempt = 0; attempt < 20 && IsProcessRunning(pid); ++attempt) {
        Sleep(50);
    }
    for (int attempt = 0; attempt < 40; ++attempt) {
        Sleep(100);
        const DWORD replacement = FindImeServicePid();
        if (replacement && replacement != pid) {
            log.Write("ImeService restarted clean", ERROR_SUCCESS, replacement, session);
            return;
        }
    }
    if (service_path.empty()) {
        return;
    }
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION info{};
    if (CreateProcessW(service_path.c_str(), nullptr, nullptr, nullptr, FALSE,
                       CREATE_NO_WINDOW, nullptr, nullptr, &startup, &info)) {
        CloseHandle(info.hThread);
        CloseHandle(info.hProcess);
        log.Write("ImeService restart launched", ERROR_SUCCESS, 0, session);
    } else {
        log.Write("CreateProcessW unload service", GetLastError(), 0, session);
    }
}

// One line per real stall, written even when diagnostics are off. It records
// whether the service call site still carried our patch at the moment the
// insertion side went quiet, which is what decides the root fix.
void AppendStallLog(const std::wstring& directory, LONG raw, LONG cache, DWORD pid,
                    int patched, LONG calls, LONG inserts, LONG call_age, LONG insert_age) {
    const std::wstring path = directory + L"\\insert-stall.log";
    HANDLE file = CreateFileW(path.c_str(), FILE_APPEND_DATA,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return;
    }
    SYSTEMTIME stamp{};
    GetLocalTime(&stamp);
    char line[288];
    const int length = std::snprintf(
        line, sizeof(line),
        "%04d-%02d-%02d %02d:%02d:%02d raw=%ld cache=%ld ime=%lu patched=%d calls=%ld inserts=%ld call_age=%ldms insert_age=%ldms\r\n",
        stamp.wYear, stamp.wMonth, stamp.wDay, stamp.wHour, stamp.wMinute,
        stamp.wSecond, raw, cache, pid, patched, calls, inserts, call_age, insert_age);
    if (length > 0) {
        DWORD written = 0;
        WriteFile(file, line, static_cast<DWORD>(length), &written, nullptr);
    }
    CloseHandle(file);
}

void AppendInjectLog(const std::wstring& directory, DWORD pid, ULONGLONG cost_ms, int ok,
                     LONG hook_result) {
    const std::wstring path = directory + L"\\inject.log";
    HANDLE file = CreateFileW(path.c_str(), FILE_APPEND_DATA,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return;
    }
    SYSTEMTIME stamp{};
    GetLocalTime(&stamp);
    char line[160];
    const int length = std::snprintf(line, sizeof(line),
        "%04d-%02d-%02d %02d:%02d:%02d pid=%lu cost=%llu ms ok=%d install=%ld\r\n",
        stamp.wYear, stamp.wMonth, stamp.wDay, stamp.wHour, stamp.wMinute,
        stamp.wSecond, pid, static_cast<unsigned long long>(cost_ms), ok, hook_result);
    if (length > 0) {
        DWORD written = 0;
        WriteFile(file, line, static_cast<DWORD>(length), &written, nullptr);
    }
    CloseHandle(file);
}

// The service DLL can stay loaded in ImeService while its candidate hook
// silently stops firing. Restarting the service hid that: the restart looked
// like our fix and erased the only evidence. This now only records the moment
// it happens, with the service-side call counters, so the two possibilities
// (relay never reached / relay reached but declined) can be told apart.
void EnsureServiceInsertAlive() {
    static LONG prev_raw = 0;
    static LONG prev_cache = 0;
    static ULONGLONG stale_since = 0;
    static ULONGLONG last_note = 0;
    static LONG stale_raw_start = 0;
    if (!g_controller) {
        return;
    }
    bool single_char = false;
    bool disabled = false;
    g_controller->ReadFlags(single_char, disabled);
    const LONG raw = g_controller->RawSeq();
    const LONG cache = g_controller->CacheReadySeq();
    const ULONGLONG now = GetTickCount64();
    const bool cache_moved = cache != prev_cache;
    prev_raw = raw;
    prev_cache = cache;
    if (disabled || cache_moved || raw - cache <= 24) {
        stale_since = 0;
        return;
    }
    if (stale_since == 0) {
        stale_since = now;
        stale_raw_start = raw;
        return;
    }
    if (raw - stale_raw_start < 10 || now - stale_since < 30000 ||
        now - last_note < 300000) {
        return;
    }
    last_note = now;
    stale_since = 0;
    const DWORD service_pid = FindImeServicePid();
    HMODULE service_module = service_pid ? FindImeServiceExeBase(service_pid) : nullptr;
    const int patched =
        (service_pid && service_module && ServiceHookSitePatched(service_pid, service_module))
            ? 1
            : 0;
    const LONG calls = g_controller->ServiceCalls();
    const LONG inserts = g_controller->ServiceInserts();
    const DWORD tick = GetTickCount();
    const LONG call_age = calls ? static_cast<LONG>(tick - static_cast<DWORD>(g_controller->LastCallMs())) : -1;
    const LONG insert_age =
        inserts ? static_cast<LONG>(tick - static_cast<DWORD>(g_controller->LastInsertMs())) : -1;
    AppendStallLog(ModuleDirectory(), raw, cache, service_pid, patched, calls, inserts,
                   call_age, insert_age);
}

DWORD ReadSetting(const wchar_t* name, DWORD fallback) {
    DWORD value = fallback;
    DWORD size = sizeof(value);
    DWORD type = 0;
    if (RegGetValueW(HKEY_CURRENT_USER, kSettingsKey, name, RRF_RT_REG_DWORD, &type,
                     &value, &size) != ERROR_SUCCESS) {
        return fallback;
    }
    return value;
}

void WriteSetting(const wchar_t* name, DWORD value) {
    RegSetKeyValueW(HKEY_CURRENT_USER, kSettingsKey, name, REG_DWORD, &value, sizeof(value));
}

bool RunSchTasks(const std::wstring& args) {
    const std::wstring command = L"schtasks.exe " + args;
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION info{};
    if (!CreateProcessW(nullptr, const_cast<wchar_t*>(command.c_str()), nullptr, nullptr,
                        FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &startup, &info)) {
        return false;
    }
    WaitForSingleObject(info.hProcess, 10000);
    DWORD exit_code = 0;
    GetExitCodeProcess(info.hProcess, &exit_code);
    CloseHandle(info.hThread);
    CloseHandle(info.hProcess);
    return exit_code == 0;
}

bool IsAutoStartEnabled() {
    // A scheduled task with /rl HIGHEST runs elevated at logon without a UAC
    // prompt, so the exe only needs one authorization when the task is created.
    return RunSchTasks(L"/query /tn \"DoubaoTableHook\" /fo CSV");
}

void SetAutoStart(bool enabled) {
    if (enabled) {
        // Remove any legacy Run-key entry so only the scheduled task starts
        // the exe at logon.
        HKEY key = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, kRunKey, 0, KEY_SET_VALUE, &key) ==
            ERROR_SUCCESS) {
            RegDeleteValueW(key, kRunValue);
            RegCloseKey(key);
        }
        const std::wstring quoted = L"\"" + g_exe_path + L"\"";
        RunSchTasks(L"/create /tn \"DoubaoTableHook\" /tr " + quoted +
                    L" /sc ONLOGON /rl HIGHEST /f");
    } else {
        RunSchTasks(L"/delete /tn \"DoubaoTableHook\" /f");
    }
}

void ShowTrayMenu() {
    if (!g_controller) {
        return;
    }
    bool single_char = false;
    bool disabled = false;
    g_controller->ReadFlags(single_char, disabled);
    const bool auto_start = IsAutoStartEnabled();

    HMENU menu = CreatePopupMenu();
    if (!menu) {
        return;
    }
    AppendMenuW(menu, MF_STRING | (auto_start ? MF_CHECKED : 0), kMenuAutoStart, L"开机自启");
    AppendMenuW(menu, MF_STRING | (single_char ? MF_CHECKED : 0), kMenuSingleChar, L"仅挂接单字");
    AppendMenuW(menu, MF_STRING | (disabled ? MF_CHECKED : 0), kMenuDisable, L"关闭挂接");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, kMenuExit, L"退出");

    POINT point{};
    GetCursorPos(&point);
    SetForegroundWindow(g_tray_window);
    const UINT command = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON,
                                        point.x, point.y, 0, g_tray_window, nullptr);
    DestroyMenu(menu);

    switch (command) {
        case kMenuAutoStart:
            SetAutoStart(!auto_start);
            break;
        case kMenuSingleChar:
            single_char = !single_char;
            g_controller->SetSingleChar(single_char);
            WriteSetting(L"SingleChar", single_char ? 1 : 0);
            break;
        case kMenuDisable:
            disabled = !disabled;
            g_controller->SetInsertEnabled(!disabled);
            WriteSetting(L"Disabled", disabled ? 1 : 0);
            break;
        case kMenuExit:
            g_controller->SetInsertEnabled(false);
            DestroyWindow(g_tray_window);
            break;
        default:
            break;
    }
    PostMessageW(g_tray_window, WM_NULL, 0, 0);
}

LRESULT CALLBACK TrayWindowProc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    switch (message) {
        case kTrayCallback:
            if (lparam == WM_RBUTTONUP || lparam == WM_CONTEXTMENU ||
                lparam == WM_LBUTTONDBLCLK) {
                ShowTrayMenu();
            }
            return 0;
        case WM_TIMER:
            if (wparam == kServiceTimer) {
                EnsureServiceInjected();
                EnsureClientHookForForeground();
                EnsureServiceInsertAlive();
            }
            return 0;
        case kSelectionMessage: {
            const WORD key = g_pending_selection_key;
            g_pending_selection_key = 0;
            if (key) {
                SendVirtualKey(key, false);
                Sleep(20);
                SendVirtualKey(key, true);
            }
            return 0;
        }
        case kPageMessage: {
            const WORD key = g_pending_page_key;
            g_pending_page_key = 0;
            if (key) {
                SendVirtualKey(key, false);
                Sleep(20);
                SendVirtualKey(key, true);
            }
            return 0;
        }
        case WM_CLOSE:
            Shell_NotifyIconW(NIM_DELETE, &g_tray_icon);
            DestroyWindow(window);
            return 0;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        default:
            return DefWindowProcW(window, message, wparam, lparam);
    }
}

// ImeWatchdog re-launches ImeService within about two seconds whenever it
// decides to restart it. The tray timer alone would notice that late, and the
// injection itself can burn several seconds, so the user sees a long stretch
// without the table block. Watch the service pid from its own thread and start
// injecting the moment a new process appears.
DWORD WINAPI ServiceWatchProc(LPVOID) {
    DWORD last_pid = 0;
    while (!g_service_watch_stop.load(std::memory_order_relaxed)) {
        const DWORD pid = FindImeServicePid();
        if (pid != last_pid) {
            last_pid = pid;
            if (pid) {
                EnsureServiceInjected();
            } else {
                std::lock_guard<std::mutex> guard(g_inject_mutex);
                g_injected_pid = 0;
            }
        }
        Sleep(300);
    }
    return 0;
}

DWORD WINAPI UnloadStaleProc(LPVOID) {
    const LoaderLog log(ModuleDirectory());
    UnloadStaleClientHooks(log, g_dll_path);
    return 0;
}

int RunTray(HINSTANCE instance) {
    constexpr wchar_t kClassName[] = L"DoubaoTableTrayWindow";
    HICON app_icon = LoadIconW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1));
    if (!app_icon) {
        app_icon = LoadIconW(nullptr, IDI_APPLICATION);
    }
    WNDCLASSW window_class{};
    window_class.lpfnWndProc = TrayWindowProc;
    window_class.hInstance = instance;
    window_class.lpszClassName = kClassName;
    window_class.hIcon = app_icon;
    if (!RegisterClassW(&window_class)) {
        return 5;
    }
    g_tray_window = CreateWindowExW(0, kClassName, L"", 0, 0, 0, 0, 0,
                                    HWND_MESSAGE, nullptr, instance, nullptr);
    if (!g_tray_window) {
        return 6;
    }

    g_tray_icon.cbSize = sizeof(g_tray_icon);
    g_tray_icon.hWnd = g_tray_window;
    g_tray_icon.uID = 1;
    g_tray_icon.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    g_tray_icon.uCallbackMessage = kTrayCallback;
    g_tray_icon.hIcon = app_icon;
    lstrcpynW(g_tray_icon.szTip, L"豆包简单鹤", ARRAYSIZE(g_tray_icon.szTip));
    Shell_NotifyIconW(NIM_ADD, &g_tray_icon);

    EnsureServiceInjected();
    SetTimer(g_tray_window, kServiceTimer, 2000, nullptr);
    g_service_watch_stop.store(false, std::memory_order_relaxed);
    HANDLE service_watch = CreateThread(nullptr, 0, ServiceWatchProc, nullptr, 0, nullptr);
    HANDLE client_sweep = CreateThread(nullptr, 0, UnloadStaleProc, nullptr, 0, nullptr);
    if (client_sweep) {
        CloseHandle(client_sweep);
    }

    MSG message;
    while (GetMessageW(&message, nullptr, 0, 0) > 0) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }

    g_service_watch_stop.store(true, std::memory_order_relaxed);
    if (service_watch) {
        WaitForSingleObject(service_watch, 2000);
        CloseHandle(service_watch);
    }
    KillTimer(g_tray_window, kServiceTimer);
    Shell_NotifyIconW(NIM_DELETE, &g_tray_icon);
    return 0;
}

constexpr int kResourceHookDll = 101;
constexpr int kResourceCodeTable = 102;
constexpr int kResourceAux = 104;

bool FileHasSize(const std::wstring& path, ULONGLONG expected) {
    WIN32_FILE_ATTRIBUTE_DATA attributes{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &attributes)) {
        return false;
    }
    const ULONGLONG size =
        (static_cast<ULONGLONG>(attributes.nFileSizeHigh) << 32) | attributes.nFileSizeLow;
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

std::wstring ResolvePayload(const std::wstring& directory) {
    const std::wstring external = directory + L"\\DoubaoTableHook.dll";
    if (GetFileAttributesW(external.c_str()) != INVALID_FILE_ATTRIBUTES) {
        return external;
    }

    wchar_t local_app_data[MAX_PATH];
    const DWORD length = GetEnvironmentVariableW(L"LOCALAPPDATA", local_app_data, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) {
        return {};
    }
    const std::wstring root = std::wstring(local_app_data) + L"\\DoubaoTableHook";
    wchar_t tag[64] = L"default";
    WIN32_FILE_ATTRIBUTE_DATA exe_attributes{};
    if (GetFileAttributesExW(g_exe_path.c_str(), GetFileExInfoStandard, &exe_attributes)) {
        std::swprintf(tag, ARRAYSIZE(tag), L"%08lX%08lX",
                      exe_attributes.ftLastWriteTime.dwHighDateTime,
                      exe_attributes.ftLastWriteTime.dwLowDateTime);
    }
    const std::wstring payload = root + L"\\" + tag;
    CreateDirectoryW(root.c_str(), nullptr);
    CreateDirectoryW(payload.c_str(), nullptr);

    const std::wstring dll = payload + L"\\DoubaoTableHook.dll";
    const std::wstring table = payload + L"\\code_table.txt";
    const std::wstring aux = payload + L"\\aux1.tsv";
    if (!ExtractResource(kResourceHookDll, dll) ||
        !ExtractResource(kResourceCodeTable, table) ||
        !ExtractResource(kResourceAux, aux)) {
        return {};
    }
    return dll;
}
#endif

}  // namespace

int WINAPI WinMain(HINSTANCE instance, HINSTANCE, LPSTR, int) {
#ifdef _WIN64
    g_exe_path = ExecutablePath();
    if (g_exe_path.empty()) {
        return 1;
    }
    if (!IsAdministrator()) {
        const HINSTANCE result = ShellExecuteW(nullptr, L"runas", g_exe_path.c_str(),
                                               nullptr, nullptr, SW_SHOWNORMAL);
        return reinterpret_cast<std::intptr_t>(result) > 32 ? 0 : 1;
    }

    const std::wstring directory = ModuleDirectory();
    g_diag_enabled = GetFileAttributesW((directory + L"\\diag.flag").c_str()) != INVALID_FILE_ATTRIBUTES;
    g_diag_path = directory + L"\\doubao-table-diag.log";
    Diag("loader start path=%ls", directory.c_str());
    const LoaderLog log(directory);
    TerminateStaleLoaders(log);

    HANDLE tray_mutex = CreateMutexW(nullptr, FALSE, L"Local\\DoubaoTableHook.Tray");
    if (!tray_mutex) {
        return 1;
    }
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(tray_mutex);
        return 0;
    }

    g_dll_path = ResolvePayload(directory);
    if (g_dll_path.empty() ||
        GetFileAttributesW(g_dll_path.c_str()) == INVALID_FILE_ATTRIBUTES) {
        MessageBoxW(nullptr, L"缺少内置挂接文件", L"豆包简单鹤", MB_ICONERROR);
        CloseHandle(tray_mutex);
        return 2;
    }
    {
        const std::size_t slash = g_dll_path.find_last_of(L"\\/");
        const std::wstring table_path = g_dll_path.substr(0, slash) + L"\\code_table.txt";
        g_code_table_loaded = g_code_table.Load(table_path);
        if (!g_code_table_loaded) {
            log.Write("Load code table", ERROR_INVALID_DATA);
        }
    }
    if (g_diag_enabled) {
        const std::size_t slash = g_dll_path.find_last_of(L"\\/");
        if (slash != std::wstring::npos) {
            const std::wstring payload_flag =
                g_dll_path.substr(0, slash) + L"\\diag.flag";
            HANDLE flag = CreateFileW(payload_flag.c_str(), GENERIC_WRITE,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                      OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (flag != INVALID_HANDLE_VALUE) {
                CloseHandle(flag);
            }
        }
    }
    // Sweeping every process for stale client hooks takes tens of seconds on
    // a busy desktop. Run it after the service injection so a fresh start
    // restores the candidate block first and never waits for the sweep.
    Controller controller;
    if (!controller.Start(log)) {
        CloseHandle(tray_mutex);
        return 4;
    }
    g_controller = &controller;

    const bool single_char = ReadSetting(L"SingleChar", 0) != 0;
    const bool disabled = ReadSetting(L"Disabled", 0) != 0;
    controller.SetSingleChar(single_char);
    controller.SetInsertEnabled(!disabled);
    if (IsAutoStartEnabled()) {
        SetAutoStart(true);
    }

    g_local_module = LoadLibraryW(g_dll_path.c_str());
    if (!g_local_module) {
        log.Write("LoadLibraryW local hook", GetLastError());
        CloseHandle(tray_mutex);
        return 1;
    }
    g_native_selection = ServiceUsesNativeSelection();
    g_keyboard_hook = SetWindowsHookExW(WH_KEYBOARD_LL, LowLevelKeyboardProc, nullptr, 0);
    if (!g_keyboard_hook) {
        log.Write("SetWindowsHookExW keyboard", GetLastError());
    }
    else {
        log.Write("SetWindowsHookExW keyboard", ERROR_SUCCESS);
    }

    const int result = RunTray(instance);
    controller.SetInsertEnabled(false);
    if (g_keyboard_hook) {
        UnhookWindowsHookEx(g_keyboard_hook);
        g_keyboard_hook = nullptr;
    }
    RestartImeServiceForUnload(log);
    FreeLibrary(g_local_module);
    g_local_module = nullptr;
    CloseHandle(tray_mutex);
    return result;
#else
    (void)instance;
    return 0;
#endif
}
