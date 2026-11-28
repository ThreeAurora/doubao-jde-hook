#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace doubao_table::core {

struct RawWindowSlot {
    std::uint32_t pid = 0;
    std::uint64_t window_id = 0;
    std::string keys;
    std::int32_t sequence = 0;
};

struct ExternalResetEvent {
    std::int32_t seq = 0;
    std::uint32_t pid = 0;
    std::uint64_t window_id = 0;
};

enum class ResetOutcome {
    IgnoredDuplicate,   // seq <= consumed_reset_seq (no state or generation change)
    ClearedActive,      // target matched active foreground slot; caller should PublishRaw(true)
    ClearedBackground,  // target matched a background slot; active foreground untouched
    RecordedPending,    // target slot did not exist yet; saved for future activation
};

// Pure C++17 raw keystroke buffer manager (used by Loader, unit-testable on host).
// Slots are keyed by (pid, window_id) so HWND reuse across processes never leaks
// stale raw keys. External resets target the exact owner window without wiping
// unrelated active foreground compositions or losing background resets.
class RawBufferManager {
public:
    static constexpr std::size_t kMaxWindows = 64;
    static constexpr std::size_t kMaxKeys = 63;
    static constexpr std::size_t kMaxPendingResets = 16;

    // Switch foreground window context. Returns true if (pid, window_id) changed.
    bool SetForeground(std::uint64_t window_id, std::uint32_t pid);

    // Consume an external reset request from Client Hook.
    // Separates target slot clearing from active foreground publishing.
    ResetOutcome ConsumeExternalReset(const ExternalResetEvent& ev);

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
    struct PendingReset {
        std::uint32_t pid = 0;
        std::uint64_t window_id = 0;
    };

    RawWindowSlot& SlotFor(std::uint32_t pid, std::uint64_t window_id);
    const RawWindowSlot* FindSlot(std::uint32_t pid, std::uint64_t window_id) const;
    bool ConsumePendingFor(std::uint32_t pid, std::uint64_t window_id);

    std::vector<RawWindowSlot> slots_;
    std::vector<PendingReset> pending_resets_;
    std::uint64_t active_window_ = 0;
    std::uint32_t active_pid_ = 0;
    std::uint64_t generation_ = 1;
    std::int32_t consumed_reset_seq_ = 0;
};

}  // namespace doubao_table::core
