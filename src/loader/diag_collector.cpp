#include "loader/diag_collector.h"

#ifdef _WIN64
#include "common/log.h"
#include "common/win_util.h"

#include <array>
#include <map>
#include <utility>

namespace doubao_table::loader {
namespace {

using common::DiagCode;
using common::EmitDiagEvent;
using core::DiagEventId;
using core::DiagLevel;
using core::HealthVerdict;
using core::LoaderOperationKind;
using core::PumpStage;
using core::SettingsSource;

constexpr std::uint64_t kTraceDurationMs = 10 * 60 * 1000;
constexpr std::uint64_t kPumpGapMs = 4000;
constexpr std::uint64_t kStrandedMs = 2000;
constexpr std::uint64_t kHealthSamplePeriodMs = 2000;
constexpr std::uint64_t kSummaryPeriodMs = 30000;
constexpr std::uint64_t kSnapshotDelayMs = 5000;
constexpr DWORD kCollectorWaitMs = 30;
constexpr std::size_t kTrackedServiceLimit = 128;
constexpr std::size_t kTrackedHostLimit = 2048;
constexpr std::uint64_t kMaxCandidatesPerCallback = 64;

struct ServiceProgress {
    std::uint64_t entries = 0;
    std::uint64_t plans = 0;
    std::uint64_t failed_plans = 0;
    std::uint64_t no_plan = 0;
    std::uint64_t dedup = 0;
    std::uint64_t inserts = 0;
    bool observed = false;
};

std::string RedactedPath(const std::wstring& path) {
    if (path.empty()) {
        return {};
    }
    for (const wchar_t* variable : {L"LOCALAPPDATA", L"USERPROFILE"}) {
        const auto prefix = common::ReadEnvVar(variable);
        const auto length = prefix.size();
        if (length != 0 && path.size() >= length &&
            _wcsnicmp(path.c_str(), prefix.c_str(), length) == 0 &&
            (path.size() == length || path[length] == L'\\' || path[length] == L'/')) {
            const auto sanitized = std::wstring(L"%") + variable + L"%" + path.substr(length);
            return common::WideToUtf8(sanitized.data(), sanitized.size());
        }
    }
    // An UNC server/share or a custom path can carry names. Keep only its
    // location category when it is outside known user directories.
    return path.compare(0, 2, L"\\\\") == 0 ? "%NETWORK_PATH%" : "%EXTERNAL_PATH%";
}

struct ServiceSelection {
    std::uint32_t pid = 0;
    std::uint64_t created = 0;
    LONG count = -1;
};

ServiceSelection ReadSelection(const ipc::ControlBlock& state) {
    for (unsigned attempt = 0; attempt < 4; ++attempt) {
        const LONG version = ipc::ReadLong(state.service_inventory_version);
        if (version & 1) {
            continue;
        }
        const ServiceSelection selected{
            static_cast<std::uint32_t>(ipc::ReadLong(state.selected_service_pid)),
            static_cast<std::uint64_t>(ipc::ReadLong64(state.selected_service_creation)),
            ipc::ReadLong(state.service_inventory_count)};
        if (version == ipc::ReadLong(state.service_inventory_version)) {
            return selected;
        }
    }
    return {};
}

}  // namespace

struct DiagCollector::Collection {
    core::FlightRecorder history;
    core::DiagHealthEvaluator health;
    std::array<std::string, 60> health_lines;
    struct SlotObservation {
        std::uint64_t since = 0;
        std::uint32_t claim = 0;
    };
    std::array<SlotObservation, core::DiagTransportPool::kTotalCapacity> held_slots{};
    std::map<std::pair<std::uint32_t, std::uint64_t>, ServiceProgress> services;
    std::map<std::uint32_t, bool> hosts;
    std::unique_ptr<DiagSnapshot> pending;
    std::uint64_t health_count = 0;
    std::uint64_t stranded = 0;
    std::uint64_t invalid = 0;
    std::uint64_t old_session_events = 0;
    std::uint64_t last_client_seq = 0;
    std::uint64_t last_service_seq = 0;
    std::uint32_t roles = 0;
    std::uint64_t trace_until = 0;
    bool manual_off = false;

    bool pump_gap = false;
    DWORD previous_flag_error = ERROR_SUCCESS;
    std::uint64_t next_sample = 0;
    std::uint64_t next_summary = 0;
    std::uint64_t previous_client_keys = 0;
    HealthVerdict previous_verdict = HealthVerdict::Unknown;
    std::uint64_t previous_drops = 0;
    std::uint64_t previous_stranded = 0;
    DWORD previous_write_error = ERROR_SUCCESS;
    bool previous_loss = false;
    std::uint64_t automatic_at = 0;
    std::uint64_t automatic_qpc = 0;
    HealthVerdict automatic_reason = HealthVerdict::Unknown;

    std::uint32_t ReportedHosts() const {
        std::uint32_t reported = 0;
        for (const auto& host : hosts) {
            reported += host.second;
        }
        return reported;
    }

    void Observe(const core::DiagEvent& event) {
        roles |= core::DiagRoleBit(event.role);
        if (event.role == core::DiagRole::Service) {
            last_service_seq = event.producer_seq;
            const auto instance = std::make_pair(event.pid, event.process_creation_time);
            if (!event.process_creation_time || (services.size() >= kTrackedServiceLimit &&
                                                 services.find(instance) == services.end())) {
                return;
            }
            auto& stats = services[instance];
            if (event.event_id == DiagEventId::CandidateCallback) {
                stats.observed |= event.args[core::CandidateCallbackArgs::kIpcOk] == DiagCode(true);
                stats.entries =
                    (std::max)(stats.entries, event.args[core::CandidateCallbackArgs::kCallbackId]);
            } else if (event.event_id == DiagEventId::ServiceInstallResult &&
                       event.args[core::ServiceInstallArgs::kWin32Error] == ERROR_SUCCESS) {
                stats.observed = true;
            } else if (event.event_id == DiagEventId::CandidateInsertResult) {
                ++stats.plans;
                const auto inserted = (std::min)(event.args[core::CandidateInsertArgs::kInserted],
                                                 kMaxCandidatesPerCallback);
                if (inserted == 0) {
                    ++stats.failed_plans;
                }
                stats.inserts += inserted;
            } else if (event.event_id == DiagEventId::CandidateAck) {
                switch (static_cast<core::SkipReason>(
                    event.args[core::CandidateAckArgs::kExitReason])) {
                    case core::SkipReason::NoPlan:
                        ++stats.no_plan;
                        break;
                    case core::SkipReason::Dedup:
                        ++stats.dedup;
                        break;
                    default:
                        break;
                }
            }
        } else if (event.role == core::DiagRole::Client) {
            last_client_seq = event.producer_seq;
            if (event.event_id == DiagEventId::ClientSeen && hosts.size() < kTrackedHostLimit) {
                hosts[event.pid] = true;
            }
        } else if (event.event_id == DiagEventId::ClientRegistration &&
                   event.args[core::ClientRegistrationArgs::kResult] ==
                       DiagCode(core::ClientRegResult::Registered) &&
                   hosts.size() < kTrackedHostLimit) {
            const auto pid = event.args[core::ClientRegistrationArgs::kTargetPid];
            hosts.try_emplace(static_cast<std::uint32_t>(pid), false);
        }
    }
};

DiagCollector::DiagCollector(ipc::ControlOwner& control)
    : control_(control),
      clock_{static_cast<std::uint64_t>(ipc::ReadLong64(control.state()->qpc_origin)),
             control.qpc_frequency(), control.unix_origin_us()} {}

DiagCollector::~DiagCollector() {
    Stop();
    if (wake_) {
        CloseHandle(wake_);
    }
}

bool DiagCollector::Start(const std::wstring& app_dir) {
    try {
        collection_ = std::make_unique<Collection>();
        wake_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        if (!wake_) {
            return false;
        }
        const bool writer_started = writer_.Start(app_dir, control_.session_id(), clock_);
        thread_ = std::thread([this] { Run(); });
        if (!writer_started) {
            EmitDiagEvent(
                &control_, DiagEventId::LoaderOperation, DiagLevel::Error,
                {DiagCode(LoaderOperationKind::StartDiagnostics), false, writer_.LastError()});
        }
        return true;
    } catch (...) {
        writer_.Stop();
        return false;
    }
}

bool DiagCollector::Stop() {
    if (thread_.joinable()) {
        stopping_.store(true, std::memory_order_release);
        SetEvent(wake_);
        thread_.join();
    }
    return writer_.Stop();
}

void DiagCollector::SetSessionPaths(const std::wstring& app, const std::wstring& payload,
                                    const std::wstring& scheme) {
    writer_.SetSessionPaths(std::make_shared<const core::DiagSessionPaths>(
        core::DiagSessionPaths{RedactedPath(app), RedactedPath(payload), RedactedPath(scheme)}));
}

void DiagCollector::Pulse(PumpStage stage) noexcept {
    pump_stage_.store(stage, std::memory_order_relaxed);
    pump_ms_.store(GetTickCount64(), std::memory_order_release);
}

void DiagCollector::ToggleTrace() noexcept {
    trace_toggles_.fetch_add(1, std::memory_order_relaxed);
    if (wake_) {
        SetEvent(wake_);
    }
}

void DiagCollector::RequestSnapshot() noexcept {
    manual_snapshot_.store(true, std::memory_order_release);
    if (wake_) {
        SetEvent(wake_);
    }
}

void DiagCollector::DrainPool(std::uint64_t now) {
    auto& c = *collection_;
    auto& state = *control_.state();
    const auto session = control_.session_id();
    std::size_t index = 0;
    c.stranded = 0;
    state.diag_pool.VisitSlots([&](core::DiagSlot& slot) {
        auto& observation = c.held_slots[index++];
        const auto slot_state = core::diag_atomic::Load(slot.state);
        if (slot_state == core::Writing || slot_state == core::Reading) {
            const auto claim = core::diag_atomic::Load(slot.claim);
            if (!observation.since || observation.claim != claim) {
                observation = {now, claim};
            }
            if (now - observation.since >= kStrandedMs) {
                ++c.stranded;
            }
        } else {
            observation.since = 0;
        }
        if (slot_state != core::Ready) {
            return;
        }
        core::DiagEvent event;
        if (!core::DiagTransportPool::TryPop(slot, event)) {
            return;
        }
        if (event.session_id != session) {
            ++c.old_session_events;
            return;
        }
        if (!core::ValidDiagEvent(event) || event.qpc_ticks == 0 ||
            event.qpc_ticks > common::QueryQpcNow() + clock_.qpc_frequency) {
            ++c.invalid;
            return;
        }
        writer_.Offer(event);
        if (event.level != DiagLevel::Trace) {
            c.history.Record(event);
            c.Observe(event);
        }
    });
}

bool DiagCollector::CheckPumpGap(std::uint64_t pump_age, bool stopping) {
    auto& c = *collection_;
    const bool gap = pump_age > kPumpGapMs;
    if (stopping || gap == c.pump_gap) {
        return false;
    }
    c.pump_gap = gap;
    EmitDiagEvent(&control_, DiagEventId::PumpGap, gap ? DiagLevel::Warn : DiagLevel::Info,
                  {pump_age, DiagCode(pump_stage_.load(std::memory_order_relaxed)), !gap});
    return true;
}

void DiagCollector::UpdateTraceConfig(std::uint64_t now) {
    auto& c = *collection_;
    const auto& state = *control_.state();
    const auto flag_error = writer_.FlagError();
    if (flag_error != c.previous_flag_error) {
        c.previous_flag_error = flag_error;
        EmitDiagEvent(&control_, DiagEventId::LoaderOperation,
                      flag_error ? DiagLevel::Warn : DiagLevel::Info,
                      {DiagCode(LoaderOperationKind::ReadTraceFlag), false, flag_error});
    }
    if (c.trace_until && now >= c.trace_until) {
        c.trace_until = 0;
    }
    const auto toggles = trace_toggles_.exchange(0, std::memory_order_relaxed);
    if (toggles % 2) {
        if (control_.TraceEnabled()) {
            c.trace_until = 0;
            c.manual_off = true;
        } else {
            c.trace_until = now + kTraceDurationMs;
        }
    }
    const bool flag_present = writer_.TraceFlagPresent();
    const bool trace = c.trace_until || (!c.manual_off && flag_present);
    if (control_.SetTraceEnabled(trace)) {
        const auto source =
            c.trace_until ? SettingsSource::TrayOn
                          : (c.manual_off ? SettingsSource::TrayOff : SettingsSource::FlagFile);
        EmitDiagEvent(&control_, DiagEventId::SettingsEffective, DiagLevel::Info,
                      {core::kDiagNa, DiagCode(source), trace,
                       DiagCode(ipc::ReadLong(state.diag_config_epoch))});
    }
}

void DiagCollector::SampleHealth(std::uint64_t now, std::uint64_t pump_age, bool stopping) {
    auto& c = *collection_;
    const auto& state = *control_.state();
    const auto session = control_.session_id();
    core::HealthSnapshot sample;
    sample.now_ms = now;
    sample.session_id = session;
    sample.foreground_id = ipc::ReadLong64(state.foreground_hwnd);
    const auto selection = ReadSelection(state);
    sample.service_pid = selection.pid;
    sample.service_creation_time = selection.created;
    sample.service_inventory_known = selection.count >= 0;
    sample.ll_enters = ipc::ReadLong64(state.ll_enters);
    sample.ll_exits = ipc::ReadLong64(state.ll_exits);
    sample.raw_publishes = ipc::ReadLong64(state.raw_publishes);
    sample.non_empty_raw_publishes = ipc::ReadLong64(state.non_empty_raw_publishes);
    sample.raw_seq = control_.RawSeq();
    sample.candidate_ready_seq = control_.CandidateReadySeq();
    sample.cache_ready_seq = control_.CacheReadySeq();
    sample.service_calls = control_.ServiceCalls();
    sample.service_inserts = control_.ServiceInserts();
    sample.pump_age_ms = pump_age;
    const auto local_drops = static_cast<std::uint32_t>(ipc::ReadLong(state.diag_drop_local));
    sample.diag_drops = control_.DiagDrops() + writer_.Drops() + local_drops;
    sample.insert_enabled = ipc::ReadLong(state.insert_enabled) != 0;
    sample.composition_active = control_.CompositionActive();
    const auto client_keys = static_cast<std::uint64_t>(ipc::ReadLong64(state.client_key_messages));
    sample.ll_expected = client_keys != c.previous_client_keys;
    c.previous_client_keys = client_keys;
    const auto found = c.services.find({sample.service_pid, sample.service_creation_time});
    const bool unique = selection.count == 1;
    if (!unique) {
        sample.service_calls = 0;
        sample.service_inserts = 0;
        sample.candidate_ready_seq = 0;
    }
    if (found != c.services.end()) {
        const auto& progress = found->second;
        sample.service_observed = progress.observed && unique;
        sample.service_local_entries =
            unique ? static_cast<std::uint64_t>(ipc::ReadLong64(state.service_local_entries))
                   : progress.entries;
        sample.plan_count = progress.plans;
        sample.failed_plans = progress.failed_plans;
        sample.no_plan_count = progress.no_plan;
        sample.dedup_count = progress.dedup;
        if (!unique) {
            sample.service_inserts = static_cast<std::uint32_t>(progress.inserts);
        }
    }

    // A final sample is useful in the snapshot, but must not advance abnormal streaks.
    const auto decision =
        stopping ? core::HealthDecision{c.previous_verdict, 0, false} : c.health.Sample(sample);
    c.health_lines[c.health_count++ % c.health_lines.size()] =
        core::FormatDiagHealth(sample, decision);
    const bool summary = now >= c.next_summary || decision.verdict != c.previous_verdict;
    c.previous_verdict = decision.verdict;
    EmitDiagEvent(&control_, DiagEventId::HealthSample, DiagLevel::Info,
                  {DiagCode(decision.verdict), decision.consecutive, sample.ll_enters,
                   sample.non_empty_raw_publishes, sample.service_local_entries,
                   sample.service_calls, sample.service_inserts, sample.service_pid},
                  summary ? 0 : core::kDiagFlagFlightOnly);
    c.next_sample = now + kHealthSamplePeriodMs;
    ReportHealthSummary(now, stopping, sample.diag_drops, local_drops, sample.service_observed);
    if (decision.snapshot && !c.automatic_at) {
        c.automatic_at = now + kSnapshotDelayMs;
        c.automatic_qpc = common::QueryQpcNow();
        c.automatic_reason = decision.verdict;
    }
}

void DiagCollector::ReportHealthSummary(std::uint64_t now, bool stopping, std::uint64_t diag_drops,
                                        std::uint32_t local_drops, bool service_observed) {
    auto& c = *collection_;
    const auto write_error = writer_.LastError();
    const bool loss = diag_drops != c.previous_drops || c.stranded != 0;
    const bool transport_changed = loss != c.previous_loss || c.stranded != c.previous_stranded ||
                                   write_error != c.previous_write_error;
    c.previous_drops = diag_drops;
    c.previous_loss = loss;
    c.previous_stranded = c.stranded;
    c.previous_write_error = write_error;
    if (now >= c.next_summary || transport_changed || stopping) {
        EmitDiagEvent(&control_, DiagEventId::DiagTransport,
                      loss || write_error ? DiagLevel::Warn : DiagLevel::Info,
                      {control_.DiagDrops(), local_drops, writer_.Drops(), c.stranded, write_error,
                       c.history.Overwritten(), c.invalid, c.old_session_events});
    }
    if (now >= c.next_summary || stopping) {
        c.next_summary = now + kSummaryPeriodMs;
        EmitDiagEvent(&control_, DiagEventId::DiagCoverage, DiagLevel::Info,
                      {c.roles, core::kDiagAllRolesMask, c.hosts.size(), c.ReportedHosts(),
                       c.last_service_seq, c.last_client_seq, service_observed});
    }
}

void DiagCollector::ProcessSnapshots(std::uint64_t now, bool stopping) {
    auto& c = *collection_;
    const auto& state = *control_.state();
    const auto session = control_.session_id();
    writer_.OfferSnapshot(c.pending);
    const bool manual = manual_snapshot_.load(std::memory_order_acquire);
    const bool automatic_due = c.automatic_at && (now >= c.automatic_at || stopping);
    if (c.pending || (!manual && !automatic_due)) {
        return;
    }

    const bool is_manual = manual_snapshot_.exchange(false, std::memory_order_acq_rel);
    DrainPool(now);
    c.pending = std::make_unique<DiagSnapshot>();
    auto& snapshot = *c.pending;
    snapshot.timeline = c.history.Freeze();
    const auto stored = (std::min<std::uint64_t>)(c.health_count, c.health_lines.size());
    for (auto i = c.health_count - stored; i < c.health_count; ++i) {
        snapshot.health += c.health_lines[i % c.health_lines.size()];
    }
    auto& manifest = snapshot.manifest;
    manifest.session_id = session;
    manifest.clock = clock_;
    manifest.trigger_qpc = is_manual ? common::QueryQpcNow() : c.automatic_qpc;
    if (!snapshot.timeline.empty()) {
        manifest.first_qpc = snapshot.timeline.front().qpc_ticks;
        manifest.last_qpc = snapshot.timeline.back().qpc_ticks;
    }
    manifest.records = snapshot.timeline.size();
    manifest.overwritten = c.history.Overwritten();
    manifest.drop_busy = control_.DiagDrops();
    manifest.drop_local = DiagCode(ipc::ReadLong(state.diag_drop_local));
    manifest.drop_writer = writer_.Drops();
    manifest.stranded_slots = c.stranded;
    manifest.observed_roles = c.roles;
    manifest.config_epoch = static_cast<std::uint32_t>(ipc::ReadLong(state.diag_config_epoch));
    manifest.write_error = writer_.LastError();
    manifest.trigger_reason = c.automatic_reason;
    manifest.manual = is_manual;
    manifest.trace_enabled = control_.TraceEnabled();
    manifest.registered_hosts = static_cast<std::uint32_t>(c.hosts.size());
    manifest.reported_hosts = c.ReportedHosts();
    const auto selection = ReadSelection(state);
    manifest.service_pid = selection.pid;
    manifest.service_creation = selection.created;
    if (const auto paths = writer_.SessionPaths()) {
        manifest.paths = *paths;
    }
    if (!is_manual) {
        c.automatic_at = 0;
    }
    writer_.OfferSnapshot(c.pending);
}

void DiagCollector::Run() noexcept {
    auto& c = *collection_;
    auto& state = *control_.state();
    const auto session = control_.session_id();
    c.next_sample = GetTickCount64();
    c.next_summary = c.next_sample;

    try {
        for (;;) {
            const std::uint64_t now = GetTickCount64();
            DrainPool(now);
            const bool stopping = stopping_.load(std::memory_order_acquire);
            const auto last_pump = pump_ms_.load(std::memory_order_acquire);
            const auto pump_age = last_pump && now >= last_pump ? now - last_pump : 0;
            const bool transitioned = CheckPumpGap(pump_age, stopping);
            UpdateTraceConfig(now);

            if (now >= c.next_sample || transitioned || stopping) {
                SampleHealth(now, pump_age, stopping);
            }
            ProcessSnapshots(now, stopping);

            if (stopping) {
                DrainPool(now);
                writer_.OfferFinalSnapshot(std::move(c.pending));
                break;
            }
            WaitForSingleObject(wake_, kCollectorWaitMs);
        }
    } catch (...) {
        EmitDiagEvent(&control_, DiagEventId::LoaderOperation, DiagLevel::Error,
                      {DiagCode(LoaderOperationKind::StartDiagnostics), false, ERROR_GEN_FAILURE});
        state.diag_pool.VisitSlots([&](core::DiagSlot& slot) {
            core::DiagEvent event;
            if (core::DiagTransportPool::TryPop(slot, event) && event.session_id == session &&
                core::ValidDiagEvent(event)) {
                writer_.Offer(event);
            }
        });
    }
}

}  // namespace doubao_table::loader
#endif
