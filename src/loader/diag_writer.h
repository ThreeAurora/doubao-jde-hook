#pragma once

#ifdef _WIN64
#include "core/diag_format.h"

#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace doubao_table::loader {

struct DiagSnapshot {
    core::DiagManifest manifest{};
    std::vector<core::DiagEvent> timeline;
    std::string health;
};

class DiagWriter {
public:
    DiagWriter() = default;
    ~DiagWriter();

    bool Start(const std::wstring& app_dir, std::uint64_t session, core::DiagClock clock);
    bool Stop();
    void Offer(const core::DiagEvent& event) noexcept;
    bool OfferSnapshot(std::unique_ptr<DiagSnapshot>& snapshot) noexcept;
    void OfferFinalSnapshot(std::unique_ptr<DiagSnapshot> snapshot) noexcept;
    std::uint64_t Drops() const noexcept;
    std::uint32_t LastError() const noexcept;
    int FlagState() const noexcept; // -1 before first observation, 0 absent, 1 present.
    std::uint32_t FlagError() const noexcept;
    std::wstring Directory() const;
    void SetSessionPaths(std::shared_ptr<const core::DiagSessionPaths> paths);
    std::shared_ptr<const core::DiagSessionPaths> SessionPaths() const;
private:
    struct State;
    std::shared_ptr<State> state_;
    std::thread thread_;
};

}  // namespace doubao_table::loader
#endif
