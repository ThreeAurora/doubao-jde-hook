#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace doubao_table::core {

struct RawWindowSlot {
    std::uint64_t window_id = 0;
    std::string keys;
    std::int32_t sequence = 0;
};

struct ExternalResetEvent {
    std::int32_t seq = 0;
    std::uint32_t pid = 0;
    std::uint64_t window_id = 0;
};

// Pure C++17 raw keystroke buffer manager (used by Loader, unit-testable on host).
// Handles per-window raw buffers, foreground switches, composition generation
// tracking, and targeted external composition-end resets (e.g. mouse selection,
// click-away cancel, or same-HWND TSF document switch).
class RawBufferManager {
public:
    static constexpr std::size_t kMaxWindows = 64;
    static constexpr std::size_t kMaxKeys = 63;

    // Switch foreground window context. Returns true if foreground window changed.
    bool SetForeground(std::uint64_t window_id, std::uint32_t pid);

    // Consume an external reset request from Client Hook.
    // Only clears the active window's raw buffer if the event belongs to the
    // current foreground process or window; ignores background process resets.
    // Returns true if the active raw buffer was cleared.
    bool ConsumeExternalReset(const ExternalResetEvent& ev);

    bool AppendLetter(char lower_letter);
    bool Backspace();
    bool ClearActive();

    std::string ActiveKeys() const;
    std::size_t ActiveLength() const;
    char ActiveBack() const;
    std::uint64_t ActiveWindow() const { return active_window_; }
    std::uint32_t ActivePid() const { return active_pid_; }
    std::uint64_t Generation() const { return generation_; }
    std::int32_t ConsumedResetSeq() const { return consumed_reset_seq_; }

    void BumpGeneration() { ++generation_; }
    void SetActiveSequence(std::int32_t seq);
    std::int32_t ActiveSequence() const;

private:
    RawWindowSlot& SlotFor(std::uint64_t window_id);
    const RawWindowSlot* FindSlot(std::uint64_t window_id) const;

    std::vector<RawWindowSlot> slots_;
    std::uint64_t active_window_ = 0;
    std::uint32_t active_pid_ = 0;
    std::uint64_t generation_ = 1;
    std::int32_t consumed_reset_seq_ = 0;
};

}  // namespace doubao_table::core
