#include "loader/injector.h"

#ifdef _WIN64
#include "common/foreground_scenario.h"

#include <tlhelp32.h>

#include <algorithm>
#include <cstdint>

namespace doubao_table::loader {
namespace {

using common::DiagCode;
using common::EmitDiagEvent;
using core::ClientRegResult;
using core::ClientUninstallSource;
using core::DiagEventId;
using core::DiagLevel;
using core::IntegrityObserver;
using core::IntegrityResult;
using core::LoaderOperationKind;
using core::ServiceAttemptResult;
using core::ServiceContractSource;
using core::ServiceRecoveryStage;
using core::ServiceStage;
constexpr auto kFlight = core::kDiagFlagFlightOnly;
constexpr DWORD kWatchPollMs = 300;
constexpr std::uint64_t kServiceCheckPeriodMs = 2000;

void ReportServiceRecovery(const ipc::ControlOwner& control, std::uint64_t attempt_id,
                           DWORD old_pid, DWORD new_pid, DWORD error, ServiceRecoveryStage stage,
                           std::uint64_t start) {
    EmitDiagEvent(&control, DiagEventId::ServiceRecovery, error ? DiagLevel::Warn : DiagLevel::Info,
                  {attempt_id, old_pid, new_pid, error,
                   common::QpcElapsedUs(start, common::QueryQpcNow(), control.qpc_frequency()),
                   DiagCode(stage)});
}

std::uint64_t FiletimeValue(FILETIME value) {
    return (static_cast<std::uint64_t>(value.dwHighDateTime) << 32) | value.dwLowDateTime;
}

std::uint64_t QueryCreationTime(DWORD pid, DWORD& error) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) {
        error = GetLastError();
        return 0;
    }
    FILETIME birth{}, exit{}, kernel{}, user{};
    if (!GetProcessTimes(process, &birth, &exit, &kernel, &user)) {
        error = GetLastError();
    }
    CloseHandle(process);
    return FiletimeValue(birth);
}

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
    const bool active =
        GetExitCodeThread(thread, &exit_code) && exit_code == STILL_ACTIVE &&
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

ServiceManager::ServiceManager(const std::wstring& dll_path, ipc::ControlOwner* control)
    : dll_path_(dll_path), control_(control) {}

ServiceManager::~ServiceManager() {
    StopBackgroundThreads();
    for (const auto& entry : client_hooks_) {
        RemoveClientRegistration(entry, ClientUninstallSource::LoaderShutdown);
    }
}

void ServiceManager::RemoveClientRegistration(const ClientThreadHook& entry,
                                              ClientUninstallSource source) {
    const BOOL removed = UnhookWindowsHookEx(entry.hook);
    const DWORD error = removed ? ERROR_SUCCESS : GetLastError();
    EmitDiagEvent(control_, DiagEventId::ClientUninstall,
                  removed ? DiagLevel::Info : DiagLevel::Warn,
                  {core::kDiagNotRun, core::kDiagNotRun, core::kDiagNotRun, DiagCode(source),
                   entry.pid, entry.tid, removed != FALSE, error},
                  removed ? kFlight : 0);
}

void ServiceManager::TerminateStaleLoaders() {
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
                const BOOL terminated = TerminateProcess(proc, 0);
                const DWORD error = terminated ? ERROR_SUCCESS : GetLastError();
                CloseHandle(proc);
                EmitDiagEvent(
                    nullptr, DiagEventId::LoaderOperation,
                    terminated ? DiagLevel::Info : DiagLevel::Warn,
                    {DiagCode(LoaderOperationKind::TerminateStaleLoader), terminated != FALSE,
                     error, core::kDiagNotRun, core::kDiagNa, entry.th32ProcessID});
            } else {
                EmitDiagEvent(
                    nullptr, DiagEventId::LoaderOperation, DiagLevel::Warn,
                    {DiagCode(LoaderOperationKind::TerminateStaleLoader), false, GetLastError(),
                     core::kDiagNotRun, core::kDiagNa, entry.th32ProcessID});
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

std::vector<ServiceManager::ServiceInstance> ServiceManager::EnumerateImeServices(DWORD& error) {
    error = ERROR_SUCCESS;
    std::vector<ServiceInstance> services;
    DWORD session = 0;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &session)) {
        error = GetLastError();
        return services;
    }
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        error = GetLastError();
        return services;
    }
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snapshot, &entry)) {
        do {
            if (_wcsicmp(entry.szExeFile, L"ImeService.exe") != 0) {
                continue;
            }
            DWORD instance_session = 0;
            if (!ProcessIdToSessionId(entry.th32ProcessID, &instance_session)) {
                error = GetLastError();
                continue;
            }
            if (instance_session != session) {
                continue;
            }
            DWORD instance_error = ERROR_SUCCESS;
            const auto started = QueryCreationTime(entry.th32ProcessID, instance_error);
            services.push_back({entry.th32ProcessID, started, instance_error});
        } while (Process32NextW(snapshot, &entry));
        const auto result = GetLastError();
        if (result != ERROR_NO_MORE_FILES) {
            error = result;
        }
    } else {
        error = GetLastError();
    }
    CloseHandle(snapshot);
    std::sort(services.begin(), services.end(),
              [](const auto& left, const auto& right) { return left.pid < right.pid; });
    return services;
}

void ServiceManager::ObserveInventory(DWORD selected) {
    DWORD error = ERROR_SUCCESS;
    auto instances = EnumerateImeServices(error);
    const auto selected_instance = std::find_if(
        instances.begin(), instances.end(),
        [selected](const ServiceInstance& instance) { return instance.pid == selected; });
    const auto selected_birth =
        selected_instance == instances.end() ? 0 : selected_instance->creation_time;
    auto& state = *control_->state();
    const auto old_pid = static_cast<DWORD>(ipc::ReadLong(state.selected_service_pid));
    const auto old_birth =
        static_cast<std::uint64_t>(ipc::ReadLong64(state.selected_service_creation));
    InterlockedIncrement(&state.service_inventory_version);
    InterlockedExchange64(&state.selected_service_creation, static_cast<LONG64>(selected_birth));
    InterlockedExchange(&state.selected_service_pid, static_cast<LONG>(selected));
    InterlockedExchange(&state.service_inventory_count,
                        error ? -1 : static_cast<LONG>(instances.size()));
    InterlockedIncrement(&state.service_inventory_version);
    const bool changed = !inventory_version_ || error != inventory_error_ || old_pid != selected ||
                         !std::equal(instances.begin(), instances.end(), last_inventory_.begin(),
                                     last_inventory_.end(), [](const auto& a, const auto& b) {
                                         return a.pid == b.pid &&
                                                a.creation_time == b.creation_time &&
                                                a.error == b.error;
                                     });
    if (!changed) {
        return;
    }
    ++inventory_version_;
    inventory_error_ = error;
    EmitDiagEvent(
        control_, DiagEventId::ServiceInventory, error ? DiagLevel::Warn : DiagLevel::Info,
        {instances.size(), core::kDiagNa, core::kDiagNa, error, selected, inventory_version_});
    for (const auto& instance : instances) {
        EmitDiagEvent(control_, DiagEventId::ServiceInventory,
                      instance.error ? DiagLevel::Warn : DiagLevel::Info,
                      {instances.size(), instance.pid, instance.creation_time, instance.error,
                       selected, inventory_version_});
    }
    if (old_pid != selected || old_birth != selected_birth) {
        EmitDiagEvent(control_, DiagEventId::ServiceInstanceChange, DiagLevel::Info,
                      {old_pid, selected, selected_birth, inventory_version_});
        if (old_pid == selected && old_birth && selected_birth) {
            injected_pid_ = 0;
            unsupported_pid_ = 0;
            profile_detected_ = false;
        }
    }
    last_inventory_ = std::move(instances);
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
            HANDLE modules = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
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
                    const auto start = common::QueryQpcNow();
                    const DWORD wait = WaitForSingleObject(thread, 2000);
                    const DWORD error = wait == WAIT_FAILED ? GetLastError() : ERROR_SUCCESS;
                    CloseHandle(thread);
                    EmitDiagEvent(control_, DiagEventId::LoaderOperation,
                                  wait == WAIT_OBJECT_0 ? DiagLevel::Info : DiagLevel::Warn,
                                  {DiagCode(LoaderOperationKind::UnloadStaleClient),
                                   wait == WAIT_OBJECT_0, error, wait,
                                   common::QpcElapsedUs(start, common::QueryQpcNow(),
                                                        control_->qpc_frequency()),
                                   pid});
                }
            }
            CloseHandle(proc);
        } while (!stop_watch_.load(std::memory_order_relaxed) && Process32NextW(processes, &entry));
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

bool ServiceManager::ResolveHealthCheckContract(DWORD pid, target::ResolvedProfileSnapshot& out,
                                                ServiceContractSource* source) const {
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
    const bool selected =
        target::SelectHealthCheckContract(pid, service_snap, file_valid_for_pid, file_snap, out);
    if (source) {
        const bool from_service = service_snap.verified && service_snap.pid == pid;
        *source = !selected ? ServiceContractSource::None
                            : (from_service ? ServiceContractSource::ServiceSnapshot
                                            : ServiceContractSource::FileProfile);
    }
    return selected;
}

void ServiceManager::UpdateNativeSelection(DWORD pid) {
    target::ResolvedProfileSnapshot contract{};
    native_selection_supported_.store(
        pid && ResolveHealthCheckContract(pid, contract) && contract.native_selection,
        std::memory_order_relaxed);
}

DWORD ServiceManager::RecoverPollutedService(std::uint64_t attempt_id) {
    const auto start = common::QueryQpcNow();
    const DWORD pid = FindImeServicePid();
    if (!pid) {
        return 0;
    }
    bool is_this_build = false;
    if (!InspectServiceHookState(pid, dll_path_, is_this_build) || is_this_build) {
        return pid;
    }

    const auto report = [&](DWORD next, DWORD error, ServiceRecoveryStage stage) {
        ReportServiceRecovery(*control_, attempt_id, pid, next, error, stage, start);
    };
    report(0, ERROR_SUCCESS, ServiceRecoveryStage::PollutedServiceDetected);
    std::wstring service_path = QueryProcessImagePath(pid);
    HANDLE proc = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (!proc) {
        report(pid, GetLastError(), ServiceRecoveryStage::OpenPollutedService);
        return pid;
    }
    const BOOL terminated = TerminateProcess(proc, 0);
    report(0, terminated ? ERROR_SUCCESS : GetLastError(),
           ServiceRecoveryStage::TerminatePollutedService);
    CloseHandle(proc);

    for (int attempt = 0; attempt < 30 && IsProcessRunning(pid); ++attempt) {
        Sleep(200);
    }

    if (!service_path.empty()) {
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION info{};
        if (CreateProcessW(service_path.c_str(), nullptr, nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                           nullptr, nullptr, &startup, &info)) {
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
            report(new_pid, ERROR_SUCCESS, ServiceRecoveryStage::WaitForCleanService);
            return new_pid;
        }
    }
    report(0, ERROR_TIMEOUT, ServiceRecoveryStage::WaitForCleanService);
    return 0;
}

void ServiceManager::ReportStage(std::uint64_t id, DWORD pid, ServiceStage stage,
                                 std::uint64_t start, DWORD error, std::uint64_t wait,
                                 std::uint64_t exit, std::uint64_t bytes) {
    const bool failed = error || (wait != core::kDiagNotRun && wait != WAIT_OBJECT_0) ||
                        (stage == ServiceStage::InitExit && exit != core::kDiagNa && exit != 0);
    EmitDiagEvent(control_, DiagEventId::ServiceStageResult,
                  failed ? DiagLevel::Warn : DiagLevel::Trace,
                  {id, pid, DiagCode(stage), error, wait, exit, bytes,
                   common::QpcElapsedUs(start, common::QueryQpcNow(), control_->qpc_frequency())});
}

void ServiceManager::InjectIntoService(DWORD pid, std::uint64_t attempt_id) {
    auto start = common::QueryQpcNow();
    if (!local_module_) {
        ReportStage(attempt_id, pid, ServiceStage::LocalModule, start, ERROR_MOD_NOT_FOUND);
        return;
    }
    FARPROC local_init = GetProcAddress(local_module_, "DoubaoTableInitialize");
    if (!local_init) {
        ReportStage(attempt_id, pid, ServiceStage::LocalExport, start, GetLastError());
        return;
    }
    start = common::QueryQpcNow();
    HANDLE proc = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                                  PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
                              FALSE, pid);
    ReportStage(attempt_id, pid, ServiceStage::OpenProcess, start,
                proc ? ERROR_SUCCESS : GetLastError());
    if (!proc) {
        return;
    }

    const SIZE_T bytes = (dll_path_.size() + 1) * sizeof(wchar_t);
    start = common::QueryQpcNow();
    void* remote_path =
        VirtualAllocEx(proc, nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    ReportStage(attempt_id, pid, ServiceStage::Allocate, start,
                remote_path ? ERROR_SUCCESS : GetLastError());
    if (!remote_path) {
        CloseHandle(proc);
        return;
    }
    SIZE_T written = 0;
    start = common::QueryQpcNow();
    const BOOL copied = WriteProcessMemory(proc, remote_path, dll_path_.c_str(), bytes, &written);
    const DWORD copy_error =
        copied ? (written == bytes ? ERROR_SUCCESS : ERROR_PARTIAL_COPY) : GetLastError();
    ReportStage(attempt_id, pid, ServiceStage::Copy, start, copy_error, core::kDiagNotRun,
                core::kDiagNa, written);
    if (copy_error) {
        VirtualFreeEx(proc, remote_path, 0, MEM_RELEASE);
        CloseHandle(proc);
        return;
    }

    const auto load_lib = reinterpret_cast<LPTHREAD_START_ROUTINE>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW"));
    start = common::QueryQpcNow();
    HANDLE thread = CreateRemoteThread(proc, nullptr, 0, load_lib, remote_path, 0, nullptr);
    ReportStage(attempt_id, pid, ServiceStage::StartLoad, start,
                thread ? ERROR_SUCCESS : GetLastError());
    DWORD load_ok = 0;
    if (thread) {
        start = common::QueryQpcNow();
        const DWORD wait = WaitForSingleObject(thread, 6000);
        ReportStage(attempt_id, pid, ServiceStage::WaitLoad, start,
                    wait == WAIT_FAILED ? GetLastError() : ERROR_SUCCESS, wait);
        if (wait == WAIT_OBJECT_0) {
            start = common::QueryQpcNow();
            const BOOL read = GetExitCodeThread(thread, &load_ok);
            ReportStage(attempt_id, pid, ServiceStage::LoadExit, start,
                        !read ? GetLastError() : (load_ok ? ERROR_SUCCESS : ERROR_DLL_INIT_FAILED),
                        wait);
        }
        CloseHandle(thread);
    }
    VirtualFreeEx(proc, remote_path, 0, MEM_RELEASE);
    if (!load_ok) {
        CloseHandle(proc);
        return;
    }

    start = common::QueryQpcNow();
    HMODULE remote_mod = FindModuleBase(pid, L"DoubaoTableHook.dll");
    ReportStage(attempt_id, pid, ServiceStage::FindModule, start,
                remote_mod ? ERROR_SUCCESS : ERROR_MOD_NOT_FOUND);
    if (!remote_mod) {
        CloseHandle(proc);
        return;
    }

    const auto offset = reinterpret_cast<std::uintptr_t>(local_init) -
                        reinterpret_cast<std::uintptr_t>(local_module_);
    const auto remote_init = reinterpret_cast<LPTHREAD_START_ROUTINE>(
        reinterpret_cast<std::uintptr_t>(remote_mod) + offset);
    start = common::QueryQpcNow();
    thread = CreateRemoteThread(proc, nullptr, 0, remote_init, nullptr, 0, nullptr);
    ReportStage(attempt_id, pid, ServiceStage::StartInit, start,
                thread ? ERROR_SUCCESS : GetLastError());
    if (thread) {
        start = common::QueryQpcNow();
        const DWORD wait = WaitForSingleObject(thread, 6000);
        ReportStage(attempt_id, pid, ServiceStage::WaitInit, start,
                    wait == WAIT_FAILED ? GetLastError() : ERROR_SUCCESS, wait);
        if (wait == WAIT_OBJECT_0) {
            start = common::QueryQpcNow();
            DWORD init_res = ERROR_GEN_FAILURE;
            const BOOL read = GetExitCodeThread(thread, &init_res);
            ReportStage(attempt_id, pid, ServiceStage::InitExit, start,
                        read ? ERROR_SUCCESS : GetLastError(), wait,
                        read ? init_res : core::kDiagNa);
        }
        CloseHandle(thread);
    }
    CloseHandle(proc);
}

bool ServiceManager::CheckServiceIntegrity(DWORD pid, std::uint64_t attempt_id) {
    const HMODULE mod = FindModuleBase(pid, L"DoubaoTableHook.dll");
    const HMODULE exe = FindModuleBase(pid, L"ImeService.exe");
    target::ResolvedProfileSnapshot contract{};
    auto source = ServiceContractSource::None;
    const bool have_contract = mod && exe && ResolveHealthCheckContract(pid, contract, &source);
    target::PatchObservation check{};
    const bool intact =
        have_contract && target::IsRemoteContractPatched(pid, exe, contract, &check);
    const auto result = !have_contract ? IntegrityResult::NotChecked
                        : intact       ? IntegrityResult::Ok
                        : check.error  ? IntegrityResult::Unreadable
                                       : IntegrityResult::Mismatch;
    const bool changed = last_health_pid_ != pid || last_health_status_ != result;
    last_health_pid_ = pid;
    last_health_status_ = result;
    EmitDiagEvent(control_, DiagEventId::ServiceHealthCheck,
                  result != IntegrityResult::Ok && changed ? DiagLevel::Warn : DiagLevel::Info,
                  {attempt_id, pid, mod != nullptr, exe != nullptr, DiagCode(source),
                   DiagCode(result), check.error, check.site_read},
                  changed ? 0 : kFlight);
    if (have_contract) {
        EmitDiagEvent(
            control_, DiagEventId::ServiceIntegrity,
            changed ? (intact ? DiagLevel::Info : DiagLevel::Warn) : DiagLevel::Trace,
            {DiagCode(contract.strategy), intact,
             contract.strategy == static_cast<int>(target::HookStrategy::CandidateBuilderDetour)
                 ? target::kDetourPatchSize
                 : target::kPagingPatchSize,
             DiagCode(check.stage), check.error, check.site_read,
             DiagCode(IntegrityObserver::Loader), check.relay_read},
            kFlight);
    }
    return intact;
}

void ServiceManager::EnsureServiceInjected(DWORD pid) {
    if (!pid) {
        injected_pid_ = 0;
        unsupported_pid_ = 0;
        RefreshActiveProfile(0);
        UpdateNativeSelection(0);
        return;
    }
    if (pid == unsupported_pid_) {
        return;
    }

    const auto start = common::QueryQpcNow();
    const auto id = ++attempt_sequence_;
    const auto started =
        static_cast<std::uint64_t>(ipc::ReadLong64(control_->state()->selected_service_creation));
    const auto report = [&](ServiceAttemptResult outcome, DWORD error) {
        EmitDiagEvent(
            control_, DiagEventId::ServiceAttempt, error ? DiagLevel::Warn : DiagLevel::Info,
            {id, pid, DiagCode(outcome),
             common::QpcElapsedUs(start, common::QueryQpcNow(), control_->qpc_frequency()), error,
             started});
    };

    RefreshActiveProfile(pid);
    UpdateNativeSelection(pid);
    if (pid == injected_pid_) {
        if (CheckServiceIntegrity(pid, id)) {
            return;
        }
        injected_pid_ = 0;
    }
    report(ServiceAttemptResult::Started, ERROR_SUCCESS);

    DWORD session = 0;
    if (!ProcessIdToSessionId(pid, &session)) {
        report(ServiceAttemptResult::Aborted, GetLastError());
        return;
    }
    pid = RecoverPollutedService(id);
    service_pid_.store(pid, std::memory_order_relaxed);
    if (!pid) {
        injected_pid_ = 0;
        RefreshActiveProfile(0);
        UpdateNativeSelection(0);
        report(ServiceAttemptResult::Aborted, ERROR_NOT_FOUND);
        return;
    }
    RefreshActiveProfile(pid);
    UpdateNativeSelection(pid);
    if (!ProcessIdToSessionId(pid, &session)) {
        report(ServiceAttemptResult::Aborted, GetLastError());
        return;
    }

    InjectIntoService(pid, id);
    UpdateNativeSelection(pid);
    const bool ok = CheckServiceIntegrity(pid, id);
    injected_pid_ = ok ? pid : 0;
    if (!ok && control_->ServiceHookResult() == ERROR_NOT_SUPPORTED) {
        target::ResolvedProfileSnapshot snap{};
        if (control_->ReadResolvedProfile(snap) && snap.pid == pid && !snap.verified) {
            unsupported_pid_ = pid;
            EmitDiagEvent(control_, DiagEventId::ServiceUnsupported, DiagLevel::Warn,
                          {id, pid, ERROR_NOT_SUPPORTED, snap.pid, snap.verified});
        }
    }
    report(ok ? ServiceAttemptResult::Healthy : ServiceAttemptResult::Unhealthy, ERROR_SUCCESS);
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
    if (!thread || pid == GetCurrentProcessId() ||
        pid == service_pid_.load(std::memory_order_relaxed)) {
        return;
    }
    // 只给真正的文本输入场景注入。全屏图形界面（游戏、全屏视频）没有输入框，
    // 注入进去只会让游戏线程替我们加载 DLL、拖慢输入，没有任何收益。
    if (!common::IsTextInputScenario(fg)) {
        for (auto it = client_hooks_.begin(); it != client_hooks_.end();) {
            if (it->pid == pid && it->tid == thread) {
                RemoveClientRegistration(*it, ClientUninstallSource::NotInputScenario);
                it = client_hooks_.erase(it);
            } else {
                ++it;
            }
        }
        return;
    }
    bool already_hooked = false;
    for (auto it = client_hooks_.begin(); it != client_hooks_.end();) {
        FILETIME creation_time{};
        if (!GetActiveThreadCreationTime(it->tid, creation_time, it->pid) ||
            CompareFileTime(&creation_time, &it->creation_time) != 0) {
            RemoveClientRegistration(*it, ClientUninstallSource::StaleThread);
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
    const DWORD error = hook ? ERROR_SUCCESS : GetLastError();
    if (hook) {
        client_hooks_.push_back({pid, thread, creation_time, hook});
    }
    if (hook || thread != last_registration_tid_ || error != last_registration_error_) {
        EmitDiagEvent(
            control_, DiagEventId::ClientRegistration, hook ? DiagLevel::Info : DiagLevel::Warn,
            {pid, thread,
             common::DiagWindowId(reinterpret_cast<std::uintptr_t>(fg), control_->session_id()),
             FiletimeValue(creation_time),
             DiagCode(hook ? ClientRegResult::Registered : ClientRegResult::Failed), error});
        last_registration_tid_ = thread;
        last_registration_error_ = error;
    }
}

void ServiceManager::RestartImeServiceForUnload() {
    const DWORD pid = FindImeServicePid();
    if (!pid) {
        return;
    }
    const auto start = common::QueryQpcNow();
    const auto report = [&](DWORD next_pid, DWORD error, ServiceRecoveryStage stage) {
        ReportServiceRecovery(*control_, 0, pid, next_pid, error, stage, start);
    };
    const std::wstring service_path = QueryProcessImagePath(pid);
    HANDLE proc = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (!proc) {
        report(0, GetLastError(), ServiceRecoveryStage::OpenSelectedService);
        return;
    }
    const BOOL terminated = TerminateProcess(proc, 0);
    report(0, terminated ? ERROR_SUCCESS : GetLastError(), ServiceRecoveryStage::TerminateService);
    CloseHandle(proc);

    for (int attempt = 0; attempt < 20 && IsProcessRunning(pid); ++attempt) {
        Sleep(50);
    }
    for (int attempt = 0; attempt < 40; ++attempt) {
        Sleep(100);
        const DWORD replacement = FindImeServicePid();
        if (replacement && replacement != pid) {
            report(replacement, ERROR_SUCCESS, ServiceRecoveryStage::WaitForReplacement);
            return;
        }
    }
    if (!service_path.empty()) {
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION info{};
        if (CreateProcessW(service_path.c_str(), nullptr, nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                           nullptr, nullptr, &startup, &info)) {
            report(info.dwProcessId, ERROR_SUCCESS, ServiceRecoveryStage::LaunchService);
            CloseHandle(info.hThread);
            CloseHandle(info.hProcess);
        } else {
            report(0, GetLastError(), ServiceRecoveryStage::LaunchService);
        }
    } else {
        report(0, ERROR_NOT_FOUND, ServiceRecoveryStage::LaunchService);
    }
}

DWORD WINAPI ServiceManager::WatchThreadProc(LPVOID param) {
    auto* self = static_cast<ServiceManager*>(param);
    DWORD last_pid = 0;
    ULONGLONG next_check = 0;
    while (!self->stop_watch_.load(std::memory_order_relaxed)) {
        const DWORD pid = FindImeServicePid();
        if (pid != last_pid) {
            last_pid = pid;
            self->native_selection_supported_.store(false, std::memory_order_relaxed);
            self->service_pid_.store(pid, std::memory_order_relaxed);
            next_check = 0;
        }
        if (GetTickCount64() >= next_check) {
            const auto start = common::QueryQpcNow();
            self->ObserveInventory(pid);
            self->EnsureServiceInjected(pid);
            const auto selected = self->service_pid_.load(std::memory_order_relaxed);
            if (selected != pid) {
                self->ObserveInventory(selected);
            }
            EmitDiagEvent(self->control_, DiagEventId::WatchTick, DiagLevel::Info,
                          {selected, kWatchPollMs,
                           common::QpcElapsedUs(start, common::QueryQpcNow(),
                                                self->control_->qpc_frequency())},
                          kFlight);
            next_check = GetTickCount64() + kServiceCheckPeriodMs;
        }
        Sleep(kWatchPollMs);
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
    const DWORD watch_error = watch_thread_ ? ERROR_SUCCESS : GetLastError();
    sweep_thread_ = CreateThread(nullptr, 0, &SweepThreadProc, this, 0, nullptr);
    const DWORD sweep_error = sweep_thread_ ? ERROR_SUCCESS : GetLastError();
    EmitDiagEvent(control_, DiagEventId::LoaderOperation,
                  watch_error ? DiagLevel::Error : DiagLevel::Info,
                  {DiagCode(LoaderOperationKind::StartServiceWatch), !watch_error, watch_error});
    EmitDiagEvent(control_, DiagEventId::LoaderOperation,
                  sweep_error ? DiagLevel::Warn : DiagLevel::Info,
                  {DiagCode(LoaderOperationKind::StartClientSweep), !sweep_error, sweep_error});
}

void ServiceManager::StopBackgroundThreads() {
    stop_watch_.store(true, std::memory_order_relaxed);
    if (watch_thread_) {
        WaitForSingleObject(watch_thread_, INFINITE);
        CloseHandle(watch_thread_);
        watch_thread_ = nullptr;
    }
    if (sweep_thread_) {
        WaitForSingleObject(sweep_thread_, INFINITE);
        CloseHandle(sweep_thread_);
        sweep_thread_ = nullptr;
    }
}

}  // namespace doubao_table::loader
#endif
