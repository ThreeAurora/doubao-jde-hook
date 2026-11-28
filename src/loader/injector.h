#pragma once

#ifdef _WIN64
#include "common/log.h"
#include "ipc/control_block.h"
#include "target/doubao_profile.h"

#include <windows.h>

#include <atomic>
#include <mutex>
#include <string>
#include <vector>

namespace doubao_table::loader {

// Manages ImeService.exe discovery, pollution recovery, DLL injection,
// foreground WH_GETMESSAGE client hooks, health watch thread, and clean unload.
class ServiceManager {
public:
    ServiceManager(const std::wstring& app_dir, const std::wstring& dll_path,
                   ipc::ControlOwner* control, common::FileLogger* logger);
    ~ServiceManager();

    void SetLocalModule(HMODULE module) { local_module_ = module; }

    static void TerminateStaleLoaders(common::FileLogger* logger);
    static DWORD FindImeServicePid();

    void UnloadStaleClientHooks();
    void EnsureServiceInjected();
    void EnsureClientHookForForeground();
    void CheckInsertAlive();
    void RestartImeServiceForUnload();

    void StartBackgroundThreads();
    void StopBackgroundThreads();

    bool NativeSelectionSupported();

private:
    DWORD RecoverPollutedService();
    void InjectIntoService(DWORD pid, DWORD session);
    void RefreshActiveProfile(DWORD pid);
    bool ResolveHealthCheckContract(DWORD pid, target::ResolvedProfileSnapshot& out) const;

    static DWORD WINAPI WatchThreadProc(LPVOID param);
    static DWORD WINAPI SweepThreadProc(LPVOID param);

    std::wstring app_dir_;
    std::wstring dll_path_;
    ipc::ControlOwner* control_ = nullptr;
    common::FileLogger* logger_ = nullptr;
    common::FileLogger stall_logger_;
    common::FileLogger inject_logger_;

    HMODULE local_module_ = nullptr;
    std::mutex inject_mutex_;
    DWORD injected_pid_ = 0;
    DWORD unsupported_pid_ = 0;
    DWORD profile_pid_ = 0;
    target::DoubaoProfile active_profile_{};
    bool profile_detected_ = false;

    struct ClientThreadHook {
        DWORD tid;
        FILETIME creation_time;
        HHOOK hook;
    };
    std::vector<ClientThreadHook> client_hooks_;

    std::atomic<bool> stop_watch_{false};
    HANDLE watch_thread_ = nullptr;

    // Stall detector state.
    LONG prev_cache_ = 0;
    ULONGLONG stale_since_ = 0;
    ULONGLONG last_stall_note_ = 0;
    LONG stale_raw_start_ = 0;
    LONG inject_failures_ = 0;
};

}  // namespace doubao_table::loader
#endif
