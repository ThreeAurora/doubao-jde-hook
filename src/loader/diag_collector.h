#pragma once

#ifdef _WIN64
#include "ipc/control_block.h"
#include "loader/diag_writer.h"

#include <atomic>
#include <memory>
#include <thread>

namespace doubao_table::loader {

class DiagCollector {
public:
    explicit DiagCollector(ipc::ControlOwner& control);
    ~DiagCollector();

    bool Start(const std::wstring& app_dir);
    bool Stop();
    void SetSessionPaths(const std::wstring& app, const std::wstring& payload,
                         const std::wstring& scheme);
    void Pulse(unsigned stage) noexcept;
    void ToggleTrace() noexcept;
    void RequestSnapshot() noexcept;
    bool TraceEnabled() const noexcept { return control_.TraceEnabled(); }
    std::wstring Directory() const { return writer_.Directory(); }
    std::uint32_t LastWriteError() const { return writer_.LastError(); }

private:
    struct Collection;
    void Run() noexcept;

    ipc::ControlOwner& control_;
    DiagWriter writer_;
    core::DiagClock clock_;
    std::unique_ptr<Collection> collection_;
    std::thread thread_;
    HANDLE wake_ = nullptr;
    std::atomic<bool> stopping_{false};
    std::atomic<std::uint64_t> pump_ms_{0};
    std::atomic<unsigned> pump_stage_{0};
    std::atomic<unsigned> trace_toggles_{0};
    std::atomic<bool> manual_snapshot_{false};
};

}  // namespace doubao_table::loader
#endif
