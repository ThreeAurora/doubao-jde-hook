#include "core/diag_health.h"

namespace doubao_table::core {
namespace {

HealthVerdict Classify(const HealthSnapshot& s, const HealthSnapshot& prev, bool baseline) {
    if (s.pump_age_ms > 4000) {
        return HealthVerdict::PumpStall;
    }
    if (!s.insert_enabled) {
        return HealthVerdict::Disabled;
    }
    if (!baseline || s.session_id != prev.session_id || s.now_ms < prev.now_ms ||
        s.now_ms - prev.now_ms > 6000 || !prev.insert_enabled) {
        return HealthVerdict::Unknown;
    }
    if (s.service_inventory_known && prev.service_inventory_known &&
        (s.service_pid != prev.service_pid ||
         s.service_creation_time != prev.service_creation_time)) {
        return HealthVerdict::ServiceChanged;
    }
    if (s.foreground_id != prev.foreground_id || s.ll_enters < prev.ll_enters ||
        s.non_empty_raw_publishes < prev.non_empty_raw_publishes ||
        s.service_local_entries < prev.service_local_entries || s.plan_count < prev.plan_count ||
        s.failed_plans < prev.failed_plans) {
        return HealthVerdict::Unknown;
    }
    if (s.ll_expected && s.ll_enters == prev.ll_enters) {
        return HealthVerdict::LlSilent;
    }
    if (!s.service_inventory_known || !prev.service_inventory_known) {
        return s.composition_active && s.non_empty_raw_publishes != prev.non_empty_raw_publishes
                   ? HealthVerdict::Unknown
                   : HealthVerdict::Idle;
    }
    const auto plans = s.plan_count - prev.plan_count;
    const auto failed = s.failed_plans - prev.failed_plans;
    if (s.service_inserts != prev.service_inserts || plans > failed) {
        return HealthVerdict::Healthy;
    }
    if (failed != 0) {
        return HealthVerdict::NoInsert;
    }
    if (s.no_plan_count != prev.no_plan_count || s.dedup_count != prev.dedup_count) {
        return HealthVerdict::Healthy;
    }
    if (!s.composition_active || s.non_empty_raw_publishes == prev.non_empty_raw_publishes) {
        return HealthVerdict::Idle;
    }
    if (s.service_calls != prev.service_calls ||
        s.service_local_entries != prev.service_local_entries ||
        s.candidate_ready_seq != prev.candidate_ready_seq) {
        return HealthVerdict::Healthy;
    }
    if (s.service_pid && s.service_observed && s.diag_drops == prev.diag_drops) {
        return HealthVerdict::ServiceSilent;
    }
    return HealthVerdict::Unknown;
}

}  // namespace

HealthDecision DiagHealthEvaluator::Sample(const HealthSnapshot& current) noexcept {
    if (initialized_ && previous_.session_id != current.session_id) {
        snapshot_taken_.fill(false);
        last_ = HealthVerdict::Unknown;
        consecutive_ = 0;
    }
    const auto verdict = Classify(current, previous_, initialized_);
    previous_ = current;
    initialized_ = true;
    if (verdict != last_) {
        last_ = verdict;
        consecutive_ = 0;
    }
    if (consecutive_ < UINT32_MAX) {
        ++consecutive_;
    }
    const bool abnormal =
        verdict == HealthVerdict::PumpStall || verdict == HealthVerdict::LlSilent ||
        verdict == HealthVerdict::ServiceSilent || verdict == HealthVerdict::NoInsert;
    const auto reason = static_cast<unsigned>(verdict);
    const auto last = last_snapshot_[reason];
    const bool cooled = !snapshot_taken_[reason] ||
                        (current.now_ms >= last && current.now_ms - last >= kCooldownMs);
    const bool snapshot = abnormal && consecutive_ >= kAbnormalWindows && cooled;
    if (snapshot) {
        last_snapshot_[reason] = current.now_ms;
        snapshot_taken_[reason] = true;
    }
    return {verdict, consecutive_, snapshot};
}

}  // namespace doubao_table::core
