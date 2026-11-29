#pragma once

#include "core/diag_event.h"

#include <array>

namespace doubao_table::core {

struct HealthSnapshot {
    std::uint64_t now_ms = 0;
    std::uint64_t session_id = 0;
    std::uint64_t service_creation_time = 0;
    std::uint64_t foreground_id = 0;
    std::uint64_t ll_enters = 0;
    std::uint64_t ll_exits = 0;
    std::uint64_t raw_publishes = 0;
    std::uint64_t non_empty_raw_publishes = 0;
    std::uint64_t service_local_entries = 0;
    std::uint64_t plan_count = 0;
    std::uint64_t failed_plans = 0;
    std::uint64_t no_plan_count = 0;
    std::uint64_t dedup_count = 0;
    std::uint32_t raw_seq = 0;
    std::uint32_t candidate_ready_seq = 0;
    std::uint32_t cache_ready_seq = 0;
    std::uint32_t service_calls = 0;
    std::uint32_t service_inserts = 0;
    std::uint32_t service_pid = 0;
    std::uint64_t pump_age_ms = 0;
    std::uint64_t diag_drops = 0;
    bool insert_enabled = true;
    bool service_observed = false;
    bool service_inventory_known = true;
    bool composition_active = false;
    bool ll_expected = false;  // Independent evidence of input, e.g. a Client key message.
};

struct HealthDecision {
    HealthVerdict verdict;
    std::uint32_t consecutive;
    bool snapshot;
};

class DiagHealthEvaluator {
public:
    static constexpr std::uint32_t kAbnormalWindows = 3;
    static constexpr std::uint64_t kCooldownMs = 60000;

    HealthDecision Sample(const HealthSnapshot& current) noexcept;

private:
    HealthSnapshot previous_{};
    bool initialized_ = false;
    HealthVerdict last_ = HealthVerdict::Unknown;
    std::uint32_t consecutive_ = 0;
    std::array<std::uint64_t, static_cast<unsigned>(HealthVerdict::Count)> last_snapshot_{};
    std::array<bool, static_cast<unsigned>(HealthVerdict::Count)> snapshot_taken_{};
};

}  // namespace doubao_table::core
