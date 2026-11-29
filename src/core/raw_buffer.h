#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace doubao_table::core {

struct RawWindowSlot {
    std::uint32_t pid = 0;
    std::uint64_t window_id = 0;
    std::string keys;
    std::int32_t sequence = 0;
    std::uint64_t generation = 0;
};

struct ExternalResetEvent {
    std::int32_t seq = 0;
    std::uint32_t pid = 0;
    std::uint64_t window_id = 0;
    std::uint64_t generation = 0;
};

enum class ResetOutcome {
    IgnoredDuplicate,  // seq <= consumed_reset_seq (no state or generation change)
    IgnoredStaleGeneration,
    ClearedActive,      // target matched active foreground slot; publish the cleared raw
    ClearedBackground,  // target matched a background slot; active foreground untouched
    RecordedPending,    // target slot did not exist yet; saved for future activation
    Count,
};

struct RawResetChange {
    std::size_t length_before = 0;
    std::size_t length_after = 0;
    std::int32_t pending_evicted_seq = 0;
    std::size_t pending_count = 0;
};

struct RawSlotChange {
    std::size_t evicted_slots = 0;
    std::size_t pending_applied = 0;
    std::size_t pending_stale = 0;
    bool existing = false;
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

    explicit RawBufferManager(std::uint64_t initial_generation = 1)
        : generation_(initial_generation) {}

    // Switch foreground window context. Returns true if (pid, window_id) changed.
    bool SetForeground(std::uint64_t window_id, std::uint32_t pid, RawSlotChange* change = nullptr);

    // Consume an external reset request from Client Hook.
    // Separates target slot clearing from active foreground publishing.
    ResetOutcome ConsumeExternalReset(const ExternalResetEvent& ev,
                                      RawResetChange* change = nullptr);

    bool AppendLetter(char lower_letter);
    bool Backspace();
    bool ClearActive();

    std::string ActiveKeys() const;
    std::string_view ActiveView() const;
    std::size_t ActiveLength() const;
    char ActiveBack() const;
    std::uint64_t ActiveWindow() const { return active_window_; }
    std::uint32_t ActivePid() const { return active_pid_; }
    std::uint64_t Generation() const { return generation_; }
    std::int32_t ConsumedResetSeq() const { return consumed_reset_seq_; }

    void BumpGeneration();
    void SetActiveSequence(std::int32_t seq);
    std::int32_t ActiveSequence() const;

private:
    RawWindowSlot& SlotFor(std::uint32_t pid, std::uint64_t window_id,
                           RawSlotChange* change = nullptr);
    const RawWindowSlot* FindSlot(std::uint32_t pid, std::uint64_t window_id) const;
    void ConsumePendingFor(RawWindowSlot& slot, RawSlotChange* change);

    std::vector<RawWindowSlot> slots_;
    std::vector<ExternalResetEvent> pending_resets_;
    std::uint64_t active_window_ = 0;
    std::uint32_t active_pid_ = 0;
    std::uint64_t generation_ = 1;
    std::int32_t consumed_reset_seq_ = 0;
};

}  // namespace doubao_table::core
