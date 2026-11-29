#pragma once

#ifdef _WIN64
#include "common/log.h"
#include "ipc/control_block.h"
#include "target/doubao_profile.h"

#include <windows.h>

#include <atomic>
#include <string>
#include <vector>

namespace doubao_table::loader {

// Manages ImeService.exe discovery, pollution recovery, DLL injection,
// foreground WH_GETMESSAGE client hooks, health watch thread, and clean unload.
class ServiceManager {
public:
    ServiceManager(const std::wstring& dll_path, ipc::ControlOwner* control);
    ~ServiceManager();

    void SetLocalModule(HMODULE module) { local_module_ = module; }

    struct ServiceInstance {
        DWORD pid;
        std::uint64_t creation_time;
        DWORD error;
    };
    static void TerminateStaleLoaders();
    static std::vector<ServiceInstance> EnumerateImeServices(DWORD& error);
    static DWORD FindImeServicePid();

    void EnsureClientHookForForeground();
    void RestartImeServiceForUnload();

    void StartBackgroundThreads();
    void StopBackgroundThreads();

    bool NativeSelectionSupported() const {
        return native_selection_supported_.load(std::memory_order_relaxed);
    }

private:
    void UnloadStaleClientHooks();
    void EnsureServiceInjected(DWORD pid);
    DWORD RecoverPollutedService(std::uint64_t attempt_id);
    void InjectIntoService(DWORD pid, std::uint64_t attempt_id);
    bool CheckServiceIntegrity(DWORD pid, std::uint64_t attempt_id);
    void ObserveInventory(DWORD selected);
    void ReportStage(std::uint64_t attempt_id, DWORD pid, core::ServiceStage stage,
                     std::uint64_t start, DWORD error = 0, std::uint64_t wait = core::kDiagNotRun,
                     std::uint64_t exit = core::kDiagNa, std::uint64_t bytes = core::kDiagNa);
    void RefreshActiveProfile(DWORD pid);
    void UpdateNativeSelection(DWORD pid);
    bool ResolveHealthCheckContract(DWORD pid, target::ResolvedProfileSnapshot& out,
                                    core::ServiceContractSource* source = nullptr) const;

    static DWORD WINAPI WatchThreadProc(LPVOID param);
    static DWORD WINAPI SweepThreadProc(LPVOID param);

    std::wstring dll_path_;
    ipc::ControlOwner* control_ = nullptr;

    HMODULE local_module_ = nullptr;
    std::atomic<DWORD> service_pid_{0};
    std::atomic<bool> native_selection_supported_{false};
    DWORD injected_pid_ = 0;
    DWORD unsupported_pid_ = 0;
    DWORD profile_pid_ = 0;
    target::DoubaoProfile active_profile_{};
    bool profile_detected_ = false;

    struct ClientThreadHook {
        DWORD pid;
        DWORD tid;
        FILETIME creation_time;
        HHOOK hook;
    };
    void RemoveClientRegistration(const ClientThreadHook& entry,
                                  core::ClientUninstallSource source);
    std::vector<ClientThreadHook> client_hooks_;

    std::atomic<bool> stop_watch_{false};
    HANDLE watch_thread_ = nullptr;
    HANDLE sweep_thread_ = nullptr;

    std::vector<ServiceInstance> last_inventory_;
    std::uint64_t inventory_version_ = 0;
    std::uint64_t attempt_sequence_ = 0;
    DWORD inventory_error_ = ERROR_SUCCESS;
    DWORD last_registration_error_ = ERROR_SUCCESS;
    DWORD last_registration_tid_ = 0;
    DWORD last_health_pid_ = 0;
    core::IntegrityResult last_health_status_ = core::IntegrityResult::Count;
};

}  // namespace doubao_table::loader
#endif
