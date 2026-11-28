#include "core/diag_format.h"

#include <cstdio>
#include <ctime>

namespace doubao_table::core {
namespace {

enum class Value {
    Unsigned, Signed, RawReason, Skip, Stage, Read, Verdict, RawOp, Payload, Probe,
    ResetApply, ResetPush, ServiceStage, Integrity, BridgeReason
};
struct Field {
    const char* name = nullptr;
    Value value = Value::Unsigned;
};
struct Schema {
    const char* name;
    Field fields[8];
};

// Untrusted IPC events can select only these labels and integer/enum values.
constexpr Schema kSchemas[] = {
    {"session_start", {{"build"}, {"payload_source", Value::Payload}, {"integrity_rid"}, {"elevated"}, {"windows_session"}, {"scheme_loaded"}, {"os_build"}, {"app_dir_available"}}},
    {"session_end", {{"exit_code", Value::Signed}}},
    {"payload_resolve", {{"source", Value::Payload}, {"win32_error"}, {"extracted_mask"}, {"reused_mask"}}},
    {"settings_effective", {{"feature_mask"}, {"source"}, {"trace_enabled"}, {"cfg"}}},
    {"ipc_owner_start", {{"reused_mapping"}, {"security_mask"}, {"win32_error"}, {"mapping_size"}, {"protocol"}}},
    {"loader_operation", {{"operation"}, {"result"}, {"win32_error"}, {"wait_result"}, {"duration_us"}, {"target_pid"}}},
    {"service_inventory", {{"count"}, {"pid"}, {"creation_time"}, {"win32_error"}, {"selected_pid"}, {"inventory_version"}}},
    {"service_instance_change", {{"old_pid"}, {"pid"}, {"creation_time"}, {"inventory_version"}}},
    {"service_attempt", {{"attempt_id"}, {"target_pid"}, {"result"}, {"duration_us"}, {"win32_error"}, {"creation_time"}}},
    {"service_stage_result", {{"attempt_id"}, {"target_pid"}, {"stage", Value::ServiceStage}, {"win32_error"}, {"wait_result"}, {"exit_code"}, {"bytes_written"}, {"duration_us"}}},
    {"service_health_check", {{"attempt_id"}, {"target_pid"}, {"module_present"}, {"exe_present"}, {"contract_source"}, {"result", Value::Integrity}, {"win32_error"}, {"bytes_read"}}},
    {"service_unsupported", {{"attempt_id"}, {"target_pid"}, {"hook_result"}, {"profile_pid"}, {"verified"}}},
    {"service_recovery", {{"attempt_id"}, {"old_pid"}, {"new_pid"}, {"win32_error"}, {"duration_us"}, {"stage"}}},
    {"client_registration", {{"target_pid"}, {"target_tid"}, {"window_id"}, {"creation_time"}, {"result"}, {"win32_error"}}},
    {"pump_tick", {{"previous_age_ms"}, {"stage"}, {"duration_us"}, {"period_ms"}, {"table_us"}, {"registration_us"}}},
    {"pump_gap", {{"age_ms"}, {"stage"}, {"recovered"}}},
    {"watch_tick", {{"target_pid"}, {"period_ms"}, {"duration_us"}}},
    {"health_sample", {{"verdict", Value::Verdict}, {"streak"}, {"ll_enters"}, {"non_empty_raw"}, {"service_local_entries"}, {"service_calls"}, {"service_inserts"}, {"service_pid"}}},
    {"ll_lifecycle", {{"operation"}, {"success"}, {"win32_error"}, {"hook_tid"}}},
    {"ll_slow", {{"callback_id"}, {"local_us"}, {"downstream_us"}, {"total_us"}, {"forwarded"}}},
    {"foreground_change", {{"window_id"}, {"old_window_id"}, {"foreground_pid"}, {"old_pid"}, {"len_before"}, {"len_after"}, {"gen"}, {"raw_seq"}}},
    {"raw_slot_change", {{"window_id"}, {"foreground_pid"}, {"evicted_slots"}, {"pending_applied"}, {"pending_stale"}, {"existing"}, {"pending_evicted_seq"}, {"pending_count"}}},
    {"ime_probe", {{"window_id"}, {"result"}, {"imm"}, {"ime_window"}, {"message_result"}, {"win32_error"}, {"duration_us"}, {"source"}}},
    {"raw_change", {{"op", Value::RawOp}, {"reason", Value::RawReason}, {"window_id"}, {"len_before"}, {"len_after"}, {"gen"}, {"raw_seq"}, {"published"}}},
    {"raw_decision", {{"reason", Value::RawReason}, {"key_class"}, {"down"}, {"len"}, {"swallowed"}, {"gen"}, {"raw_seq"}}},
    {"key_state_change", {{"before"}, {"after"}, {"window_id"}, {"reason", Value::RawReason}, {"gen"}, {"raw_seq"}}},
    {"cache_wait", {{"raw_seq"}, {"cache_ready_seq"}, {"duration_us"}, {"matched"}}},
    {"selection_decision", {{"route"}, {"len"}, {"count"}, {"index"}, {"queued"}, {"win32_error"}}},
    {"synthetic_input", {{"action"}, {"requested"}, {"sent"}, {"win32_error"}, {"duration_us"}}},
    {"async_action", {{"action"}, {"queued"}, {"win32_error"}, {"window_id"}, {"duration_us"}, {"result"}}},
    {"reset_apply", {{"reset_seq"}, {"target_pid"}, {"window_id"}, {"request_gen"}, {"outcome", Value::ResetApply}, {"gen"}, {"len_before"}, {"len_after"}}},
    {"ipc_view_result", {{"stage", Value::Stage}, {"win32_error"}, {"wait_result"}, {"observed_version"}, {"mapping_size"}, {"can_read_state"}, {"can_push_reset"}}},
    {"ipc_read_result", {{"slot"}, {"status", Value::Read}, {"attempts"}, {"version"}, {"len"}, {"raw_seq"}}},
    {"reset_request", {{"request_id"}, {"target_pid"}, {"window_id"}, {"gen"}, {"foreground_pid"}, {"can_push_reset"}}},
    {"reset_push", {{"request_id"}, {"reset_seq"}, {"wait_result"}, {"win32_error"}, {"wait_us"}, {"outcome", Value::ResetPush}, {"depth"}, {"evicted_seq"}}},
    {"reset_drain", {{"wait_result"}, {"win32_error"}, {"wait_us"}, {"count"}, {"cursor"}}},
    {"reset_repair", {{"wait_result"}, {"before_count"}, {"after_count"}, {"before_head"}, {"after_head"}}},
    {"diag_transport", {{"drop_busy"}, {"drop_local"}, {"drop_writer"}, {"stranded_slots"}, {"write_error"}, {"overwritten"}, {"invalid_events"}, {"old_session_events"}}},
    {"diag_coverage", {{"roles_seen"}, {"roles_expected"}, {"registered_hosts"}, {"reported_hosts"}, {"last_service_seq"}, {"last_client_seq"}, {"service_coverage"}}},
    {"service_prepare", {{"stage"}, {"win32_error"}, {"strategy"}, {"build"}, {"duration_us"}, {"instance_started"}}},
    {"layout_verify", {{"stage"}, {"verified"}, {"strategy"}, {"matches"}, {"win32_error"}}},
    {"service_install_result", {{"strategy"}, {"win32_error"}, {"patch_len"}, {"duration_us"}, {"relay_present"}, {"stage"}}},
    {"service_integrity", {{"strategy"}, {"intact"}, {"patch_len"}, {"stage"}, {"win32_error"}, {"bytes_read"}, {"observer"}, {"relay_read"}}},
    {"candidate_callback", {{"callback_id"}, {"strategy"}, {"reentry"}, {"matched"}, {"ipc_ok"}, {"raw_seq"}, {"gen"}, {"instance_started"}}},
    {"candidate_skip", {{"reason", Value::Skip}, {"callback_id"}, {"ipc_stage", Value::Stage}, {"win32_error"}, {"raw_seq"}, {"gen"}, {"len"}, {"read_status", Value::Read}}},
    {"dictionary_state", {{"main_loaded"}, {"main_items"}, {"aux_loaded"}, {"aux_items"}, {"index_loaded"}, {"index_items"}, {"duration_us"}, {"change_mask"}}},
    {"pipeline_result", {{"callback_id"}, {"raw_seq"}, {"gen"}, {"plan_count"}, {"native_count"}, {"page_size"}, {"aux"}, {"index"}}},
    {"candidate_dedup", {{"callback_id"}, {"raw_seq"}, {"index"}, {"match_mask"}}},
    {"candidate_insert_result", {{"callback_id"}, {"raw_seq"}, {"gen"}, {"planned"}, {"invalid_utf8"}, {"build_failed"}, {"inserted"}, {"index"}}},
    {"candidate_ack", {{"callback_id"}, {"raw_seq"}, {"gen"}, {"exit_reason", Value::Skip}, {"inserted"}, {"coherent"}}},
    {"cache_ack", {{"callback_id"}, {"raw_seq"}, {"gen"}, {"cache_seq"}, {"native_count"}, {"pool_count"}}},
    {"client_seen", {{"instance_started"}}},
    {"client_message", {{"message_class"}, {"instances"}, {"duration_us"}}},
    {"client_interface_state", {{"modules"}, {"present"}, {"patched"}, {"stage"}, {"failed_slot"}, {"rollback"}, {"win32_error"}, {"previously_installed"}}},
    {"client_uninstall", {{"same_instance"}, {"restored"}, {"skipped"}, {"source"},
                           {"target_pid"}, {"target_tid"}, {"registration_removed"}, {"win32_error"}}},
    {"composition_probe", {{"tsf", Value::Probe}, {"hresult", Value::Signed}, {"tsf_stage"},
                            {"imm", Value::Probe}, {"imm_bytes", Value::Signed}, {"result", Value::Probe}, {"window_id"}, {"gen"}}},
    {"composition_transition", {{"old", Value::Probe}, {"new", Value::Probe}, {"window_id"}, {"gen"}, {"owner_pid"}, {"published"}}},
    {"composition_reset_link", {{"gen"}, {"reset_seq"}, {"window_id"}, {"target_pid"}, {"wait_result"}, {"win32_error"}, {"request_id"}}},
    {"bridge_key_result", {{"route"}, {"len"}, {"gen"}, {"read_status", Value::Read}}},
    {"bridge_echo", {{"real_len", Value::Signed}, {"returned_len", Value::Signed}, {"capacity", Value::Signed}, {"source"}, {"gen"}}},
    {"bridge_sync", {{"gen"}, {"actual_len"}, {"target_len"}, {"previous_len"}, {"action_mask"}, {"replay_count"}, {"rpc_result", Value::Signed}, {"decision", Value::BridgeReason}}},
    {"bridge_session_reset", {{"gen"}, {"reason"}, {"count"}}}
};
static_assert(std::size(kSchemas) == static_cast<unsigned>(DiagEventId::Count));

template <std::size_t N>
const char* Name(const char* const (&names)[N], std::uint64_t value) {
    return value < N ? names[value] : "unknown";
}

const char* Verdict(std::uint64_t value) {
    constexpr const char* names[] = {"unknown", "healthy", "idle", "disabled", "pump_stall",
                                     "ll_silent", "service_silent", "no_insert", "service_changed"};
    return Name(names, value);
}

std::string FormatValue(Value kind, std::uint64_t value) {
    if (kind == Value::Signed) {
        if (value == (UINT64_C(1) << 63)) return "not_run";
        const auto signed_value = value <= INT64_MAX ? static_cast<std::int64_t>(value) :
                                  -1 - static_cast<std::int64_t>(UINT64_MAX - value);
        return std::to_string(signed_value);
    }
    if (value == kDiagNa) return "na";
    if (value == kDiagNotRun) return "not_run";
    switch (kind) {
        case Value::RawReason: {
            constexpr const char* names[] = {
                "none", "letter", "backspace", "foreground", "not_chinese", "caps_lock",
                "shift", "direct_selection", "legacy_selection", "pending_selection", "commit",
                "uppercase_suppressed", "escape", "non_navigation_up", "external_reset",
                "literal_flush", "modifier", "max_keys", "empty_backspace", "selection_up",
                "page_up", "alias_repeat", "synthetic", "bridge_mode"
            };
            return Name(names, value);
        }
        case Value::Skip: {
            constexpr const char* names[] = {"none", "no_control", "insert_disabled", "unverified",
                "no_raw", "seqlock_busy", "no_native_input", "no_plan", "dedup", "reentry",
                "paging_other_result"};
            return Name(names, value);
        }
        case Value::Stage: {
            constexpr const char* names[] = {"none", "loader_mutex_open", "loader_wait", "mapping_open",
                "view_map", "version", "reset_mutex_open", "service_mutex_open"};
            return Name(names, value);
        }
        case Value::Read: {
            constexpr const char* names[] = {"ok", "valid_empty", "busy_exhausted", "invalid_length"};
            return Name(names, value);
        }
        case Value::RawOp: {
            constexpr const char* names[] = {"publish", "append", "backspace", "clear", "restore"};
            return Name(names, value);
        }
        case Value::Payload: {
            constexpr const char* names[] = {"unknown", "side_by_side", "single_file"};
            return Name(names, value);
        }
        case Value::Probe: {
            constexpr const char* names[] = {"not_run", "active", "inactive", "unknown"};
            return Name(names, value);
        }
        case Value::ResetApply: {
            constexpr const char* names[] = {"ignored_duplicate", "ignored_stale_generation",
                "cleared_active", "cleared_background", "recorded_pending"};
            return Name(names, value);
        }
        case Value::ResetPush: {
            constexpr const char* names[] = {"failed", "new", "coalesced", "evicted", "stale"};
            return Name(names, value);
        }
        case Value::ServiceStage: {
            constexpr const char* names[] = {"local_module", "local_export", "open_process",
                "allocate", "copy", "start_load", "wait_load", "load_exit", "find_module",
                "start_init", "wait_init", "init_exit", "query_session", "recovery"};
            return Name(names, value);
        }
        case Value::Integrity: {
            constexpr const char* names[] = {"not_checked", "ok", "mismatch", "unreadable"};
            return Name(names, value);
        }
        case Value::BridgeReason: {
            constexpr const char* names[] = {"empty_target", "empty_actual", "generation_changed",
                "delta", "backspace", "target_changed", "drift"};
            return Name(names, value);
        }
        case Value::Verdict: return Verdict(value);
        default: return std::to_string(value);
    }
}

void Append(std::string& out, const char* field, std::string_view value) {
    out += ' ';
    out += field;
    out += '=';
    out += value;
}

template <class Integer>
void Number(std::string& out, const char* field, Integer value) {
    Append(out, field, std::to_string(value));
}

}  // namespace

std::string EscapeDiagValue(std::string_view value) {
    std::string out = "\"";
    for (const auto c : value) {
        switch (c) {
            case '\r': out += "\\r"; break;
            case '\n': out += "\\n"; break;
            case '\t': out += "\\t"; break;
            case '\\': out += "\\\\"; break;
            case '"': out += "\\\""; break;
            default:
                if (static_cast<unsigned char>(c) < 32 || c == 127) {
                    constexpr char hex[] = "0123456789abcdef";
                    out += "\\x";
                    out += hex[static_cast<unsigned char>(c) >> 4];
                    out += hex[static_cast<unsigned char>(c) & 15];
                } else {
                    out += c;
                }
        }
    }
    out += '"';
    return out;
}

std::string FormatDiagUtc(std::int64_t unix_us, bool filename) {
    auto seconds = unix_us / 1000000;
    auto fraction = unix_us % 1000000;
    if (fraction < 0) {
        --seconds;
        fraction += 1000000;
    }
    const auto time = static_cast<std::time_t>(seconds);
    std::tm utc{};
#ifdef _WIN32
    if (gmtime_s(&utc, &time) != 0) return "na";
#else
    if (!gmtime_r(&time, &utc)) return "na";
#endif
    char date[32]{};
    if (!std::strftime(date, sizeof(date), filename ? "%Y%m%dT%H%M%S" : "%Y-%m-%dT%H:%M:%S", &utc)) {
        return "na";
    }
    char suffix[16]{};
    std::snprintf(suffix, sizeof(suffix), filename ? "%06dZ" : ".%06dZ", static_cast<int>(fraction));
    return std::string(date) + suffix;
}

std::string FormatDiagEvent(const DiagEvent& event, const DiagClock& clock,
                            const DiagSessionPaths* paths) {
    const auto delta = static_cast<long double>(event.qpc_ticks) - clock.qpc_origin;
    const auto micros = clock.qpc_frequency ? delta * 1000000 / clock.qpc_frequency : 0;
    const auto utc = static_cast<long double>(clock.unix_origin_us) + micros;
    const auto valid_time = utc >= static_cast<long double>(INT64_MIN) &&
                            utc < static_cast<long double>(INT64_MAX);
    std::string out = valid_time ? FormatDiagUtc(static_cast<std::int64_t>(utc)) : "na";
    if (micros >= static_cast<long double>(INT64_MIN) && micros < static_cast<long double>(INT64_MAX)) {
        Number(out, "qpc_us", static_cast<std::int64_t>(micros));
    } else {
        Append(out, "qpc_us", "na");
    }
    Number(out, "session", event.session_id);
    Number(out, "pid", event.pid);
    Number(out, "tid", event.tid);
    Number(out, "started", event.process_creation_time);
    constexpr const char* roles[] = {"loader", "service", "client"};
    constexpr const char* levels[] = {"ERROR", "WARN", "INFO", "TRACE"};
    const auto id = static_cast<unsigned>(event.event_id);
    Append(out, "role", Name(roles, static_cast<unsigned>(event.role)));
    Append(out, "level", Name(levels, static_cast<unsigned>(event.level)));
    Append(out, "event", id < std::size(kSchemas) ? kSchemas[id].name : "unknown");
    Number(out, "seq", event.producer_seq);
    Number(out, "cfg", event.config_epoch);
    if (event.flags & kDiagFlagDeferred) Append(out, "deferred", "1");
    if (id < std::size(kSchemas)) {
        for (unsigned i = 0; i < 8 && kSchemas[id].fields[i].name; ++i) {
            const auto& field = kSchemas[id].fields[i];
            Append(out, field.name, FormatValue(field.value, event.args[i]));
        }
    }
    if (paths && event.role == DiagRole::Loader && event.event_id == DiagEventId::SessionStart) {
        Append(out, "app_dir", paths->app_directory.empty() ? "na" : EscapeDiagValue(paths->app_directory));
        Append(out, "payload_dir", paths->payload_directory.empty() ? "na" : EscapeDiagValue(paths->payload_directory));
        Append(out, "scheme_path", paths->scheme_path.empty() ? "na" : EscapeDiagValue(paths->scheme_path));
    }
    return out + '\n';
}

std::string FormatDiagManifest(const DiagManifest& m) {
    std::string out = "schema=" + std::to_string(kDiagSchema);
    Number(out, "build", kDiagBuild);
    Number(out, "protocol", 8);
    Number(out, "session", m.session_id);
    Number(out, "qpc_origin", m.clock.qpc_origin);
    Number(out, "qpc_frequency", m.clock.qpc_frequency);
    Number(out, "utc_origin_us", m.clock.unix_origin_us);
    Number(out, "trigger_qpc", m.trigger_qpc);
    Number(out, "first_qpc", m.first_qpc);
    Number(out, "last_qpc", m.last_qpc);
    Number(out, "records", m.records);
    Number(out, "overwritten", m.overwritten);
    Number(out, "drop_busy", m.drop_busy);
    Number(out, "drop_local", m.drop_local);
    Number(out, "drop_writer", m.drop_writer);
    Number(out, "stranded_slots", m.stranded_slots);
    Number(out, "observed_roles", m.observed_roles);
    Number(out, "missing_roles", 7u & ~m.observed_roles);
    Number(out, "cfg", m.config_epoch);
    Number(out, "trace_enabled", m.trace_enabled);
    Number(out, "write_error", m.write_error);
    Number(out, "registered_hosts", m.registered_hosts);
    Number(out, "reported_hosts", m.reported_hosts);
    Number(out, "service_pid", m.service_pid);
    Number(out, "service_creation", m.service_creation);
    Append(out, "app_dir", m.paths.app_directory.empty() ? "na" : EscapeDiagValue(m.paths.app_directory));
    Append(out, "payload_dir", m.paths.payload_directory.empty() ? "na" : EscapeDiagValue(m.paths.payload_directory));
    Append(out, "scheme_path", m.paths.scheme_path.empty() ? "na" : EscapeDiagValue(m.paths.scheme_path));
    Number(out, "abnormal_windows", DiagHealthEvaluator::kAbnormalWindows);
    Number(out, "cooldown_ms", DiagHealthEvaluator::kCooldownMs);
    Append(out, "trigger", m.manual ? "manual" : Verdict(static_cast<unsigned>(m.trigger_reason)));
    return out + "\ncompletion_marker=complete\n";
}

std::string FormatDiagHealth(const HealthSnapshot& s, HealthDecision decision) {
    std::string out = std::string("verdict=") + Verdict(static_cast<unsigned>(decision.verdict));
    Number(out, "at_ms", s.now_ms);
    Number(out, "consecutive", decision.consecutive);
    Number(out, "ll_enters", s.ll_enters);
    Number(out, "ll_exits", s.ll_exits);
    Number(out, "raw_publishes", s.raw_publishes);
    Number(out, "non_empty_raw_publishes", s.non_empty_raw_publishes);
    Number(out, "raw_seq", s.raw_seq);
    Number(out, "candidate_ready_seq", s.candidate_ready_seq);
    Number(out, "cache_ready_seq", s.cache_ready_seq);
    Number(out, "service_local_entries", s.service_local_entries);
    Number(out, "service_calls", s.service_calls);
    Number(out, "service_inserts", s.service_inserts);
    Number(out, "service_pid", s.service_pid);
    Number(out, "service_creation_time", s.service_creation_time);
    Number(out, "service_observed", s.service_observed);
    Number(out, "plan_count", s.plan_count);
    Number(out, "failed_plans", s.failed_plans);
    Number(out, "no_plan_count", s.no_plan_count);
    Number(out, "dedup_count", s.dedup_count);
    Number(out, "insert_enabled", s.insert_enabled);
    Number(out, "pump_age_ms", s.pump_age_ms);
    Number(out, "diag_drops", s.diag_drops);
    return out + '\n';
}

}  // namespace doubao_table::core
