#include "loader/injector.h"

#ifdef _WIN64
#include <tlhelp32.h>

#include <cstdint>

namespace doubao_table::loader {
namespace {

std::wstring QueryProcessImagePath(DWORD pid) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) {
        return {};
    }
    wchar_t path[MAX_PATH]{};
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

bool GetActiveThreadCreationTime(DWORD tid, FILETIME& creation_time, DWORD expected_pid = 0) {
    HANDLE thread = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tid);
    if (!thread) {
        return false;
    }
    DWORD exit_code = 0;
    FILETIME exit_time{}, kernel_time{}, user_time{};
    const bool active = GetExitCodeThread(thread, &exit_code) && exit_code == STILL_ACTIVE &&
                        GetThreadTimes(thread, &creation_time, &exit_time, &kernel_time, &user_time) &&
                        (!expected_pid || GetProcessIdOfThread(thread) == expected_pid);
    CloseHandle(thread);
    return active;
}

HMODULE FindModuleBase(DWORD pid, const wchar_t* module_name) {
    HANDLE modules = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 3; ++attempt) {
        modules = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (modules != INVALID_HANDLE_VALUE || GetLastError() != ERROR_BAD_LENGTH) {
            break;
        }
    }
    if (modules == INVALID_HANDLE_VALUE) {
        return nullptr;
    }
    MODULEENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    HMODULE found = nullptr;
    if (Module32FirstW(modules, &entry)) {
        do {
            if (_wcsicmp(entry.szModule, module_name) == 0) {
                found = reinterpret_cast<HMODULE>(entry.modBaseAddr);
                break;
            }
        } while (Module32NextW(modules, &entry));
    }
    CloseHandle(modules);
    return found;
}

bool InspectServiceHookState(DWORD pid, const std::wstring& expected_dll, bool& is_this_build) {
    is_this_build = false;
    HANDLE modules = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (modules == INVALID_HANDLE_VALUE) {
        return false;
    }
    MODULEENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    int found_count = 0;
    bool all_match = true;
    if (Module32FirstW(modules, &entry)) {
        do {
            if (_wcsicmp(entry.szModule, L"DoubaoTableHook.dll") == 0) {
                all_match = all_match && (_wcsicmp(entry.szExePath, expected_dll.c_str()) == 0);
                ++found_count;
            }
        } while (Module32NextW(modules, &entry));
    }
    CloseHandle(modules);
    is_this_build = (found_count == 1 && all_match);
    return found_count > 0;
}

}  // namespace

ServiceManager::ServiceManager(const std::wstring& app_dir, const std::wstring& dll_path,
                               ipc::ControlOwner* control, common::FileLogger* logger)
    : app_dir_(app_dir), dll_path_(dll_path), control_(control), logger_(logger) {
    stall_logger_.Configure(app_dir_, L"insert-stall.log", false);
    inject_logger_.Configure(app_dir_, L"inject.log", false);
}

ServiceManager::~ServiceManager() {
    StopBackgroundThreads();
    for (const auto& entry : client_hooks_) {
        UnhookWindowsHookEx(entry.hook);
    }
}

void ServiceManager::TerminateStaleLoaders(common::FileLogger* logger) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        return;
    }
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    const DWORD self = GetCurrentProcessId();
    if (Process32FirstW(snapshot, &entry)) {
        do {
            if (entry.th32ProcessID == self ||
                (_wcsicmp(entry.szExeFile, L"DoubaoTableHook.exe") != 0 &&
                 _wcsicmp(entry.szExeFile, L"DoubaoTableLoader.exe") != 0)) {
                continue;
            }
            HANDLE proc = OpenProcess(PROCESS_TERMINATE, FALSE, entry.th32ProcessID);
            if (proc) {
                TerminateProcess(proc, 0);
                CloseHandle(proc);
                if (logger) {
                    logger->Log("loader", "terminated stale loader pid=%lu", entry.th32ProcessID);
                }
            }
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
                if (item.th32ProcessID != self &&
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

DWORD ServiceManager::FindImeServicePid() {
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

void ServiceManager::UnloadStaleClientHooks() {
    DWORD session = 0;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &session)) {
        return;
    }
    HMODULE local_k32 = GetModuleHandleW(L"kernel32.dll");
    const auto local_free =
        reinterpret_cast<std::uintptr_t>(GetProcAddress(local_k32, "FreeLibrary"));
    if (!local_k32 || !local_free) {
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
            DWORD proc_session = 0;
            if (!ProcessIdToSessionId(pid, &proc_session) || proc_session != session) {
                continue;
            }
            HANDLE proc = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                                          PROCESS_VM_OPERATION | PROCESS_VM_READ,
                                      FALSE, pid);
            if (!proc) {
                continue;
            }
            HANDLE modules =
                CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
            if (modules == INVALID_HANDLE_VALUE) {
                CloseHandle(proc);
                continue;
            }
            MODULEENTRY32W mod{};
            mod.dwSize = sizeof(mod);
            HMODULE hook_base = nullptr;
            HMODULE k32_base = nullptr;
            std::wstring hook_path;
            if (Module32FirstW(modules, &mod)) {
                do {
                    if (_wcsicmp(mod.szModule, L"DoubaoTableHook.dll") == 0) {
                        hook_base = reinterpret_cast<HMODULE>(mod.modBaseAddr);
                        hook_path = mod.szExePath;
                    } else if (_wcsicmp(mod.szModule, L"kernel32.dll") == 0) {
                        k32_base = reinterpret_cast<HMODULE>(mod.modBaseAddr);
                    }
                } while (Module32NextW(modules, &mod));
            }
            CloseHandle(modules);

            if (hook_base && k32_base &&
                (dll_path_.empty() || _wcsicmp(hook_path.c_str(), dll_path_.c_str()) != 0)) {
                const auto remote_free = reinterpret_cast<LPTHREAD_START_ROUTINE>(
                    reinterpret_cast<std::uintptr_t>(k32_base) +
                    (local_free - reinterpret_cast<std::uintptr_t>(local_k32)));
                HANDLE thread =
                    CreateRemoteThread(proc, nullptr, 0, remote_free, hook_base, 0, nullptr);
                if (thread) {
                    WaitForSingleObject(thread, 2000);
                    CloseHandle(thread);
                    if (logger_) {
                        logger_->Log("injector", "unloaded stale client hook pid=%lu", pid);
                    }
                }
            }
            CloseHandle(proc);
        } while (Process32NextW(processes, &entry));
    }
    CloseHandle(processes);
}

void ServiceManager::RefreshActiveProfile(DWORD pid) {
    if (!pid) {
        active_profile_ = {};
        profile_detected_ = false;
        profile_pid_ = 0;
        return;
    }
    if (pid == profile_pid_ && profile_detected_) {
        return;
    }
    const std::wstring exe_path = QueryProcessImagePath(pid);
    target::DoubaoProfile detected{};
    if (target::DetectProfileFromFile(exe_path, detected)) {
        active_profile_ = detected;
        profile_detected_ = true;
        profile_pid_ = pid;
    } else {
        // Clear any stale profile from a previous ImeService PID on failure or
        // when the new PID is an unsupported Doubao version.
        active_profile_ = {};
        profile_detected_ = false;
        profile_pid_ = 0;
    }
}

bool ServiceManager::ResolveHealthCheckContract(
    DWORD pid, target::ResolvedProfileSnapshot& out) const {
    target::ResolvedProfileSnapshot service_snap{};
    if (control_) {
        control_->ReadResolvedProfile(service_snap);
    }
    const bool file_valid_for_pid =
        profile_detected_ && profile_pid_ == pid && active_profile_.exact_known_version;
    target::ResolvedProfileSnapshot file_snap{};
    if (file_valid_for_pid) {
        file_snap.verified = true;
        file_snap.pid = pid;
        file_snap.strategy = static_cast<std::int32_t>(active_profile_.strategy);
        file_snap.native_selection = active_profile_.native_selection;
        file_snap.count_call_offset = active_profile_.count_call_offset;
        file_snap.hook_site_rva = active_profile_.hook_site_rva;
        file_snap.candidate_count_rva = active_profile_.candidate_count_rva;
    }
    return target::SelectHealthCheckContract(pid, service_snap, file_valid_for_pid, file_snap, out);
}

bool ServiceManager::NativeSelectionSupported() {
    const DWORD pid = FindImeServicePid();
    if (!pid) {
        RefreshActiveProfile(0);
        return false;
    }
    if (pid != profile_pid_ || !profile_detected_) {
        RefreshActiveProfile(pid);
    }
    target::ResolvedProfileSnapshot contract{};
    if (ResolveHealthCheckContract(pid, contract)) {
        return contract.native_selection;
    }
    return false;
}

DWORD ServiceManager::RecoverPollutedService() {
    const DWORD pid = FindImeServicePid();
    if (!pid) {
        return 0;
    }
    bool is_this_build = false;
    if (!InspectServiceHookState(pid, dll_path_, is_this_build) || is_this_build) {
        return pid;
    }

    if (logger_) {
        logger_->Log("injector", "polluted ImeService pid=%lu detected; restarting", pid);
    }
    std::wstring service_path = QueryProcessImagePath(pid);
    HANDLE proc = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (!proc) {
        return pid;
    }
    TerminateProcess(proc, 0);
    CloseHandle(proc);

    for (int attempt = 0; attempt < 30 && IsProcessRunning(pid); ++attempt) {
        Sleep(200);
    }

    if (!service_path.empty()) {
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION info{};
        if (CreateProcessW(service_path.c_str(), nullptr, nullptr, nullptr, FALSE,
                           CREATE_NO_WINDOW, nullptr, nullptr, &startup, &info)) {
            CloseHandle(info.hThread);
            CloseHandle(info.hProcess);
        }
    }

    for (int attempt = 0; attempt < 40; ++attempt) {
        Sleep(250);
        const DWORD new_pid = FindImeServicePid();
        if (!new_pid) {
            continue;
        }
        bool probe_build = false;
        if (!InspectServiceHookState(new_pid, dll_path_, probe_build)) {
            return new_pid;
        }
    }
    return 0;
}

void ServiceManager::InjectIntoService(DWORD pid, DWORD /*session*/) {
    if (!local_module_) {
        return;
    }
    FARPROC local_init = GetProcAddress(local_module_, "DoubaoTableInitialize");
    if (!local_init) {
        return;
    }
    HANDLE proc = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                                  PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
                              FALSE, pid);
    if (!proc) {
        if (logger_) {
            logger_->Log("injector", "OpenProcess failed pid=%lu err=%lu", pid, GetLastError());
        }
        return;
    }

    const SIZE_T bytes = (dll_path_.size() + 1) * sizeof(wchar_t);
    void* remote_path =
        VirtualAllocEx(proc, nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!remote_path) {
        CloseHandle(proc);
        return;
    }
    SIZE_T written = 0;
    if (!WriteProcessMemory(proc, remote_path, dll_path_.c_str(), bytes, &written) ||
        written != bytes) {
        VirtualFreeEx(proc, remote_path, 0, MEM_RELEASE);
        CloseHandle(proc);
        return;
    }

    const auto load_lib = reinterpret_cast<LPTHREAD_START_ROUTINE>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW"));
    HANDLE thread = CreateRemoteThread(proc, nullptr, 0, load_lib, remote_path, 0, nullptr);
    DWORD load_ok = 0;
    if (thread) {
        if (WaitForSingleObject(thread, 6000) == WAIT_OBJECT_0) {
            GetExitCodeThread(thread, &load_ok);
        }
        CloseHandle(thread);
    }
    VirtualFreeEx(proc, remote_path, 0, MEM_RELEASE);
    if (!load_ok) {
        CloseHandle(proc);
        return;
    }

    HMODULE remote_mod = FindModuleBase(pid, L"DoubaoTableHook.dll");
    if (!remote_mod) {
        CloseHandle(proc);
        return;
    }

    const auto offset = reinterpret_cast<std::uintptr_t>(local_init) -
                        reinterpret_cast<std::uintptr_t>(local_module_);
    const auto remote_init = reinterpret_cast<LPTHREAD_START_ROUTINE>(
        reinterpret_cast<std::uintptr_t>(remote_mod) + offset);
    thread = CreateRemoteThread(proc, nullptr, 0, remote_init, nullptr, 0, nullptr);
    if (thread) {
        if (WaitForSingleObject(thread, 6000) == WAIT_OBJECT_0) {
            DWORD init_res = ERROR_GEN_FAILURE;
            GetExitCodeThread(thread, &init_res);
            if (logger_) {
                logger_->Log("injector", "DoubaoTableInitialize pid=%lu res=%lu", pid, init_res);
            }
        }
        CloseHandle(thread);
    }
    CloseHandle(proc);
}

void ServiceManager::EnsureServiceInjected() {
    std::lock_guard<std::mutex> guard(inject_mutex_);
    const ULONGLONG start = GetTickCount64();
    DWORD pid = FindImeServicePid();
    if (!pid) {
        injected_pid_ = 0;
        unsupported_pid_ = 0;
        return;
    }
    if (pid == unsupported_pid_) {
        return;
    }

    RefreshActiveProfile(pid);

    if (pid == injected_pid_) {
        HMODULE mod = FindModuleBase(pid, L"DoubaoTableHook.dll");
        HMODULE exe = FindModuleBase(pid, L"ImeService.exe");
        target::ResolvedProfileSnapshot contract{};
        if (mod && exe && ResolveHealthCheckContract(pid, contract) &&
            target::IsRemoteContractPatched(pid, exe, contract)) {
            return;
        }
        injected_pid_ = 0;
    }

    DWORD session = 0;
    if (!ProcessIdToSessionId(pid, &session)) {
        return;
    }

    pid = RecoverPollutedService();
    if (!pid) {
        injected_pid_ = 0;
        return;
    }
    RefreshActiveProfile(pid);
    if (!ProcessIdToSessionId(pid, &session)) {
        return;
    }

    InjectIntoService(pid, session);

    HMODULE mod = FindModuleBase(pid, L"DoubaoTableHook.dll");
    HMODULE exe = FindModuleBase(pid, L"ImeService.exe");
    target::ResolvedProfileSnapshot contract{};
    const bool ok = mod && exe && ResolveHealthCheckContract(pid, contract) &&
                    target::IsRemoteContractPatched(pid, exe, contract);
    injected_pid_ = ok ? pid : 0;

    if (!ok && control_ && control_->ServiceHookResult() == ERROR_NOT_SUPPORTED) {
        target::ResolvedProfileSnapshot snap{};
        if (control_->ReadResolvedProfile(snap) && snap.pid == pid && !snap.verified) {
            // Binary interface contract explicitly rejected by Service: stop retrying this PID.
            unsupported_pid_ = pid;
        }
    }

    const ULONGLONG cost = GetTickCount64() - start;
    if (cost > 1500 || (!ok && (InterlockedIncrement(&inject_failures_) % 8) == 0)) {
        const LONG hook_res = control_ ? control_->ServiceHookResult() : -1;
        inject_logger_.LogAlways("inject", "pid=%lu cost=%llu ms ok=%d install=%ld ver=%s", pid,
                                 static_cast<unsigned long long>(cost), ok ? 1 : 0, hook_res,
                                 active_profile_.version_name);
    }
}

void ServiceManager::EnsureClientHookForForeground() {
    if (!local_module_) {
        return;
    }
    const HWND fg = GetForegroundWindow();
    if (!fg) {
        return;
    }
    DWORD pid = 0;
    const DWORD thread = GetWindowThreadProcessId(fg, &pid);
    if (!thread || pid == GetCurrentProcessId() || pid == FindImeServicePid()) {
        return;
    }
    bool already_hooked = false;
    for (auto it = client_hooks_.begin(); it != client_hooks_.end();) {
        FILETIME creation_time{};
        if (!GetActiveThreadCreationTime(it->tid, creation_time) ||
            CompareFileTime(&creation_time, &it->creation_time) != 0) {
            UnhookWindowsHookEx(it->hook);
            it = client_hooks_.erase(it);
        } else {
            already_hooked = already_hooked || it->tid == thread;
            ++it;
        }
    }
    FILETIME creation_time{};
    if (already_hooked || !GetActiveThreadCreationTime(thread, creation_time, pid)) {
        return;
    }
    const auto proc =
        reinterpret_cast<HOOKPROC>(GetProcAddress(local_module_, "DoubaoTableHookProc"));
    if (!proc) {
        return;
    }
    HHOOK hook = SetWindowsHookExW(WH_GETMESSAGE, proc, local_module_, thread);
    if (hook) {
        client_hooks_.push_back({thread, creation_time, hook});
        if (logger_) {
            logger_->Log("injector", "client hook installed pid=%lu tid=%lu", pid, thread);
        }
    }
}

void ServiceManager::CheckInsertAlive() {
    if (!control_) {
        return;
    }
    bool single_char = false;
    bool disabled = false;
    control_->ReadFlags(single_char, disabled);
    const LONG raw = control_->RawSeq();
    const LONG cache = control_->CacheReadySeq();
    const ULONGLONG now = GetTickCount64();
    const bool cache_moved = (cache != prev_cache_);
    prev_cache_ = cache;
    if (disabled || cache_moved || raw - cache <= 24) {
        stale_since_ = 0;
        return;
    }
    if (stale_since_ == 0) {
        stale_since_ = now;
        stale_raw_start_ = raw;
        return;
    }
    if (raw - stale_raw_start_ < 10 || now - stale_since_ < 30000 ||
        now - last_stall_note_ < 300000) {
        return;
    }
    last_stall_note_ = now;
    stale_since_ = 0;

    const DWORD pid = FindImeServicePid();
    HMODULE exe = pid ? FindModuleBase(pid, L"ImeService.exe") : nullptr;
    target::ResolvedProfileSnapshot contract{};
    const int patched =
        (pid && exe && ResolveHealthCheckContract(pid, contract) &&
         target::IsRemoteContractPatched(pid, exe, contract))
            ? 1
            : 0;
    const LONG calls = control_->ServiceCalls();
    const LONG inserts = control_->ServiceInserts();
    const DWORD tick = GetTickCount();
    const LONG call_age =
        calls ? static_cast<LONG>(tick - static_cast<DWORD>(control_->LastCallMs())) : -1;
    const LONG insert_age =
        inserts ? static_cast<LONG>(tick - static_cast<DWORD>(control_->LastInsertMs())) : -1;

    stall_logger_.LogAlways(
        "stall",
        "raw=%ld cache=%ld ime=%lu patched=%d calls=%ld inserts=%ld call_age=%ldms "
        "insert_age=%ldms",
        raw, cache, pid, patched, calls, inserts, call_age, insert_age);
}

void ServiceManager::RestartImeServiceForUnload() {
    const DWORD pid = FindImeServicePid();
    if (!pid) {
        return;
    }
    const std::wstring service_path = QueryProcessImagePath(pid);
    HANDLE proc = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (!proc) {
        return;
    }
    TerminateProcess(proc, 0);
    CloseHandle(proc);

    for (int attempt = 0; attempt < 20 && IsProcessRunning(pid); ++attempt) {
        Sleep(50);
    }
    for (int attempt = 0; attempt < 40; ++attempt) {
        Sleep(100);
        const DWORD replacement = FindImeServicePid();
        if (replacement && replacement != pid) {
            return;
        }
    }
    if (!service_path.empty()) {
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION info{};
        if (CreateProcessW(service_path.c_str(), nullptr, nullptr, nullptr, FALSE,
                           CREATE_NO_WINDOW, nullptr, nullptr, &startup, &info)) {
            CloseHandle(info.hThread);
            CloseHandle(info.hProcess);
        }
    }
}

DWORD WINAPI ServiceManager::WatchThreadProc(LPVOID param) {
    auto* self = static_cast<ServiceManager*>(param);
    DWORD last_pid = 0;
    while (!self->stop_watch_.load(std::memory_order_relaxed)) {
        const DWORD pid = FindImeServicePid();
        if (pid != last_pid) {
            last_pid = pid;
            if (pid) {
                self->EnsureServiceInjected();
            } else {
                std::lock_guard<std::mutex> guard(self->inject_mutex_);
                self->injected_pid_ = 0;
            }
        }
        Sleep(300);
    }
    return 0;
}

DWORD WINAPI ServiceManager::SweepThreadProc(LPVOID param) {
    auto* self = static_cast<ServiceManager*>(param);
    self->UnloadStaleClientHooks();
    return 0;
}

void ServiceManager::StartBackgroundThreads() {
    stop_watch_.store(false, std::memory_order_relaxed);
    watch_thread_ = CreateThread(nullptr, 0, &WatchThreadProc, this, 0, nullptr);
    HANDLE sweep = CreateThread(nullptr, 0, &SweepThreadProc, this, 0, nullptr);
    if (sweep) {
        CloseHandle(sweep);
    }
}

void ServiceManager::StopBackgroundThreads() {
    stop_watch_.store(true, std::memory_order_relaxed);
    if (watch_thread_) {
        WaitForSingleObject(watch_thread_, 2000);
        CloseHandle(watch_thread_);
        watch_thread_ = nullptr;
    }
}

}  // namespace doubao_table::loader
#endif
