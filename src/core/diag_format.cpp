#include "core/diag_format.h"

#include "core/bridge_session.h"
#include "core/key_state.h"
#include "core/reset_queue.h"

#include <cstdio>
#include <ctime>
#include <iterator>

namespace doubao_table::core {
namespace {

enum class Value {
    Unsigned,
    PayloadSource,
    Signed,
    SettingsSource,
    LoaderOperationKind,
    ServiceAttemptResult,
    ServiceStage,
    ServiceContractSource,
    IntegrityResult,
    ServiceRecoveryStage,
    ClientRegResult,
    PumpStage,
    HealthVerdict,
    LlLifecycleOp,
    ImeConversionResult,
    ImeProbeSource,
    RawOperation,
    RawReason,
    RawKey,
    SelectionRoute,
    SyntheticActionKind,
    AsyncActionKind,
    ResetOutcome,
    IpcFailStage,
    IpcReadSlot,
    IpcReadStatus,
    ResetPushOutcome,
    ServicePrepareStage,
    HookStrategy,
    LayoutVerifyStage,
    ServiceInstallStage,
    IntegrityStage,
    IntegrityObserver,
    SkipReason,
    ClientMessageClass,
    ClientInterfaceStage,
    ClientUninstallSource,
    ProbeResultCode,
    TsfProbeStage,
    BridgeRoute,
    BridgeEchoSource,
    BridgeSyncReason,
    BridgeResetReason,
};
struct Field {
    const char* name = nullptr;
    Value value = Value::Unsigned;
};
struct Schema {
    const char* name;
    Field fields[kDiagEventArgCount];
};

// Untrusted IPC events can select only these labels and integer/enum values.
constexpr Schema kSchemas[] = {
    {"session_start",
     {
         {"build"},
         {"payload_source", Value::PayloadSource},
         {"integrity_rid"},
         {"elevated"},
         {"windows_session"},
         {"scheme_loaded"},
         {"os_build"},
         {"app_dir_available"},
     }},
    {"session_end",
     {
         {"exit_code", Value::Signed},
     }},
    {"payload_resolve",
     {
         {"source", Value::PayloadSource},
         {"win32_error"},
         {"extracted_mask"},
         {"reused_mask"},
     }},
    {"settings_effective",
     {
         {"feature_mask"},
         {"source", Value::SettingsSource},
         {"trace_enabled"},
         {"cfg"},
     }},
    {"ipc_owner_start",
     {
         {"reused_mapping"},
         {"security_mask"},
         {"win32_error"},
         {"mapping_size"},
         {"protocol"},
     }},
    {"loader_operation",
     {
         {"operation", Value::LoaderOperationKind},
         {"result"},
         {"win32_error"},
         {"wait_result"},
         {"duration_us"},
         {"target_pid"},
     }},
    {"service_inventory",
     {
         {"count"},
         {"pid"},
         {"creation_time"},
         {"win32_error"},
         {"selected_pid"},
         {"inventory_version"},
     }},
    {"service_instance_change",
     {
         {"old_pid"},
         {"pid"},
         {"creation_time"},
         {"inventory_version"},
     }},
    {"service_attempt",
     {
         {"attempt_id"},
         {"target_pid"},
         {"result", Value::ServiceAttemptResult},
         {"duration_us"},
         {"win32_error"},
         {"creation_time"},
     }},
    {"service_stage_result",
     {
         {"attempt_id"},
         {"target_pid"},
         {"stage", Value::ServiceStage},
         {"win32_error"},
         {"wait_result"},
         {"exit_code"},
         {"bytes_written"},
         {"duration_us"},
     }},
    {"service_health_check",
     {
         {"attempt_id"},
         {"target_pid"},
         {"module_present"},
         {"exe_present"},
         {"contract_source", Value::ServiceContractSource},
         {"result", Value::IntegrityResult},
         {"win32_error"},
         {"bytes_read"},
     }},
    {"service_unsupported",
     {
         {"attempt_id"},
         {"target_pid"},
         {"hook_result"},
         {"profile_pid"},
         {"verified"},
     }},
    {"service_recovery",
     {
         {"attempt_id"},
         {"old_pid"},
         {"new_pid"},
         {"win32_error"},
         {"duration_us"},
         {"stage", Value::ServiceRecoveryStage},
     }},
    {"client_registration",
     {
         {"target_pid"},
         {"target_tid"},
         {"window_id"},
         {"creation_time"},
         {"result", Value::ClientRegResult},
         {"win32_error"},
     }},
    {"pump_tick",
     {
         {"previous_age_ms"},
         {"stage", Value::PumpStage},
         {"duration_us"},
         {"period_ms"},
         {"table_us"},
         {"registration_us"},
     }},
    {"pump_gap",
     {
         {"age_ms"},
         {"stage", Value::PumpStage},
         {"recovered"},
     }},
    {"watch_tick",
     {
         {"target_pid"},
         {"period_ms"},
         {"duration_us"},
     }},
    {"health_sample",
     {
         {"verdict", Value::HealthVerdict},
         {"streak"},
         {"ll_enters"},
         {"non_empty_raw"},
         {"service_local_entries"},
         {"service_calls"},
         {"service_inserts"},
         {"service_pid"},
     }},
    {"ll_lifecycle",
     {
         {"op", Value::LlLifecycleOp},
         {"success"},
         {"win32_error"},
         {"hook_tid"},
     }},
    {"ll_slow",
     {
         {"callback_id"},
         {"local_us"},
         {"downstream_us"},
         {"total_us"},
         {"forwarded"},
     }},
    {"foreground_change",
     {
         {"window_id"},
         {"old_window_id"},
         {"foreground_pid"},
         {"old_pid"},
         {"len_before"},
         {"len_after"},
         {"gen"},
         {"raw_seq"},
     }},
    {"raw_slot_change",
     {
         {"window_id"},
         {"foreground_pid"},
         {"evicted_slots"},
         {"pending_applied"},
         {"pending_stale"},
         {"existing"},
         {"pending_evicted_seq"},
         {"pending_count"},
     }},
    {"ime_probe",
     {
         {"window_id"},
         {"result"},
         {"imm", Value::ImeConversionResult},
         {"ime_window"},
         {"message_result", Value::ImeConversionResult},
         {"win32_error"},
         {"duration_us"},
         {"source", Value::ImeProbeSource},
     }},
    {"raw_change",
     {
         {"op", Value::RawOperation},
         {"reason", Value::RawReason},
         {"window_id"},
         {"len_before"},
         {"len_after"},
         {"gen"},
         {"raw_seq"},
         {"published"},
     }},
    {"raw_decision",
     {
         {"reason", Value::RawReason},
         {"key_class", Value::RawKey},
         {"down"},
         {"len"},
         {"swallowed"},
         {"gen"},
         {"raw_seq"},
     }},
    {"key_state_change",
     {
         {"before"},
         {"after"},
         {"window_id"},
         {"reason", Value::RawReason},
         {"gen"},
         {"raw_seq"},
     }},
    {"cache_wait",
     {
         {"raw_seq"},
         {"cache_ready_seq"},
         {"duration_us"},
         {"matched"},
     }},
    {"selection_decision",
     {
         {"route", Value::SelectionRoute},
         {"len"},
         {"count"},
         {"index"},
         {"queued"},
         {"win32_error"},
     }},
    {"synthetic_input",
     {
         {"action", Value::SyntheticActionKind},
         {"requested"},
         {"sent"},
         {"win32_error"},
         {"duration_us"},
     }},
    {"async_action",
     {
         {"action", Value::AsyncActionKind},
         {"queued"},
         {"win32_error"},
         {"window_id"},
         {"duration_us"},
         {"result"},
     }},
    {"reset_apply",
     {
         {"reset_seq"},
         {"target_pid"},
         {"window_id"},
         {"request_gen"},
         {"outcome", Value::ResetOutcome},
         {"gen"},
         {"len_before"},
         {"len_after"},
     }},
    {"ipc_view_result",
     {
         {"stage", Value::IpcFailStage},
         {"win32_error"},
         {"wait_result"},
         {"observed_version"},
         {"mapping_size"},
         {"can_read_state"},
         {"can_push_reset"},
     }},
    {"ipc_read_result",
     {
         {"slot", Value::IpcReadSlot},
         {"status", Value::IpcReadStatus},
         {"attempts"},
         {"version"},
         {"len"},
         {"raw_seq"},
     }},
    {"reset_request",
     {
         {"request_id"},
         {"target_pid"},
         {"window_id"},
         {"gen"},
         {"foreground_pid"},
         {"can_push_reset"},
     }},
    {"reset_push",
     {
         {"request_id"},
         {"reset_seq"},
         {"wait_result"},
         {"win32_error"},
         {"wait_us"},
         {"outcome", Value::ResetPushOutcome},
         {"depth"},
         {"evicted_seq"},
     }},
    {"reset_drain",
     {
         {"wait_result"},
         {"win32_error"},
         {"wait_us"},
         {"count"},
         {"cursor"},
     }},
    {"reset_repair",
     {
         {"wait_result"},
         {"before_count"},
         {"after_count"},
         {"before_head"},
         {"after_head"},
     }},
    {"diag_transport",
     {
         {"drop_busy"},
         {"drop_local"},
         {"drop_writer"},
         {"stranded_slots"},
         {"write_error"},
         {"overwritten"},
         {"invalid_events"},
         {"old_session_events"},
     }},
    {"diag_coverage",
     {
         {"roles_seen"},
         {"roles_expected"},
         {"registered_hosts"},
         {"reported_hosts"},
         {"last_service_seq"},
         {"last_client_seq"},
         {"service_coverage"},
     }},
    {"service_prepare",
     {
         {"stage", Value::ServicePrepareStage},
         {"win32_error"},
         {"strategy", Value::HookStrategy},
         {"build"},
         {"duration_us"},
         {"instance_started"},
     }},
    {"layout_verify",
     {
         {"stage", Value::LayoutVerifyStage},
         {"verified"},
         {"strategy", Value::HookStrategy},
         {"matches"},
         {"win32_error"},
     }},
    {"service_install_result",
     {
         {"strategy", Value::HookStrategy},
         {"win32_error"},
         {"patch_len"},
         {"duration_us"},
         {"relay_present"},
         {"stage", Value::ServiceInstallStage},
     }},
    {"service_integrity",
     {
         {"strategy", Value::HookStrategy},
         {"intact"},
         {"patch_len"},
         {"stage", Value::IntegrityStage},
         {"win32_error"},
         {"bytes_read"},
         {"observer", Value::IntegrityObserver},
         {"relay_read"},
     }},
    {"candidate_callback",
     {
         {"callback_id"},
         {"strategy", Value::HookStrategy},
         {"reentry"},
         {"matched"},
         {"ipc_ok"},
         {"raw_seq"},
         {"gen"},
         {"instance_started"},
     }},
    {"candidate_skip",
     {
         {"reason", Value::SkipReason},
         {"callback_id"},
         {"ipc_stage", Value::IpcFailStage},
         {"win32_error"},
         {"raw_seq"},
         {"gen"},
         {"len"},
         {"read_status", Value::IpcReadStatus},
     }},
    {"dictionary_state",
     {
         {"main_loaded"},
         {"main_items"},
         {"aux_loaded"},
         {"aux_items"},
         {"index_loaded"},
         {"index_items"},
         {"duration_us"},
         {"change_mask"},
     }},
    {"pipeline_result",
     {
         {"callback_id"},
         {"raw_seq"},
         {"gen"},
         {"plan_count"},
         {"native_count"},
         {"page_size"},
         {"aux"},
         {"index"},
     }},
    {"candidate_dedup",
     {
         {"callback_id"},
         {"raw_seq"},
         {"index"},
         {"match_mask"},
     }},
    {"candidate_insert_result",
     {
         {"callback_id"},
         {"raw_seq"},
         {"gen"},
         {"planned"},
         {"invalid_utf8"},
         {"build_failed"},
         {"inserted"},
         {"index"},
     }},
    {"candidate_ack",
     {
         {"callback_id"},
         {"raw_seq"},
         {"gen"},
         {"exit_reason", Value::SkipReason},
         {"inserted"},
         {"coherent"},
     }},
    {"cache_ack",
     {
         {"callback_id"},
         {"raw_seq"},
         {"gen"},
         {"cache_seq"},
         {"native_count"},
         {"pool_count"},
     }},
    {"client_seen",
     {
         {"instance_started"},
     }},
    {"client_message",
     {
         {"message_class", Value::ClientMessageClass},
         {"instances"},
         {"duration_us"},
     }},
    {"client_interface_state",
     {
         {"modules"},
         {"present"},
         {"patched"},
         {"stage", Value::ClientInterfaceStage},
         {"failed_slot"},
         {"rollback"},
         {"win32_error"},
         {"previously_installed"},
     }},
    {"client_uninstall",
     {
         {"same_instance"},
         {"restored"},
         {"skipped"},
         {"source", Value::ClientUninstallSource},
         {"target_pid"},
         {"target_tid"},
         {"registration_removed"},
         {"win32_error"},
     }},
    {"composition_probe",
     {
         {"tsf", Value::ProbeResultCode},
         {"hresult", Value::Signed},
         {"tsf_stage", Value::TsfProbeStage},
         {"imm", Value::ProbeResultCode},
         {"imm_bytes", Value::Signed},
         {"result", Value::ProbeResultCode},
         {"window_id"},
         {"gen"},
     }},
    {"composition_transition",
     {
         {"old", Value::ProbeResultCode},
         {"new", Value::ProbeResultCode},
         {"window_id"},
         {"gen"},
         {"owner_pid"},
         {"published"},
     }},
    {"composition_reset_link",
     {
         {"gen"},
         {"reset_seq"},
         {"window_id"},
         {"target_pid"},
         {"wait_result"},
         {"win32_error"},
         {"request_id"},
     }},
    {"bridge_key_result",
     {
         {"route", Value::BridgeRoute},
         {"len"},
         {"gen"},
         {"read_status", Value::IpcReadStatus},
     }},
    {"bridge_echo",
     {
         {"real_len", Value::Signed},
         {"returned_len", Value::Signed},
         {"capacity", Value::Signed},
         {"source", Value::BridgeEchoSource},
         {"gen"},
     }},
    {"bridge_sync",
     {
         {"gen"},
         {"actual_len"},
         {"target_len"},
         {"previous_len"},
         {"action_mask"},
         {"replay_count"},
         {"rpc_result", Value::Signed},
         {"decision", Value::BridgeSyncReason},
     }},
    {"bridge_session_reset",
     {
         {"gen"},
         {"reason", Value::BridgeResetReason},
         {"count"},
     }},
    {"scenario_change",
     {
         {"text_input"},
         {"window_id"},
         {"foreground_pid"},
         {"covers_monitor"},
         {"maximized"},
         {"framed"},
         {"shell_surface"},
         {"notification_state"},
     }},
    {"ime_mode_change",
     {
         {"chinese_input"},
         {"previous"},
         {"layout"},
         {"thread_id"},
         {"foreground_pid"},
         {"source"},
         {"scenario"},
         {"raw_len"},
     }},
    {"caps_resync",
     {
         {"internal"},
         {"system"},
         {"scenario"},
         {"raw_len"},
     }},
    {"commit_text",
     {
         {"length"},
         {"hash"},
         {"c0"},
         {"c1"},
         {"c2"},
         {"c3"},
         {"c4"},
         {"c5"},
     }},
    {"raw_text",
     {
         {"length"},
         {"packed"},
     }},
    {"ll_key",
     {
         {"vk"},
         {"down"},
         {"gap_ms"},
         {"scenario"},
         {"chinese"},
         {"raw_len"},
         {"flags"},
         {"synthetic"},
     }},
    {"space_gate",
     {
         {"decision"},
         {"composition"},
         {"raw_len"},
         {"ready_len"},
         {"table_hit"},
         {"code_match"},
         {"ready_seq"},
         {"raw_seq"},
     }},
};
static_assert(std::size(kSchemas) == static_cast<std::size_t>(DiagEventId::Count));

template <std::size_t N>
const char* Name(const char* const (&names)[N], std::uint64_t value) {
    return value < N ? names[value] : "unknown";
}

const char* Verdict(std::uint64_t value) {
    constexpr const char* names[] = {
        "unknown",   "healthy",        "idle",      "disabled",        "pump_stall",
        "ll_silent", "service_silent", "no_insert", "service_changed",
    };
    static_assert(std::size(names) == static_cast<std::size_t>(HealthVerdict::Count));
    return Name(names, value);
}

std::string FormatValue(Value kind, std::uint64_t value) {
    if (kind == Value::Signed) {
        if (value == (UINT64_C(1) << 63)) {
            return "not_run";
        }
        const auto signed_value = value <= INT64_MAX
                                      ? static_cast<std::int64_t>(value)
                                      : -1 - static_cast<std::int64_t>(UINT64_MAX - value);
        return std::to_string(signed_value);
    }
    if (value == kDiagNa) {
        return "na";
    }
    if (value == kDiagNotRun) {
        return "not_run";
    }
    switch (kind) {
        case Value::PayloadSource: {
            constexpr const char* names[] = {
                "unknown",
                "side_by_side",
                "single_file",
                "embedded_dll",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(PayloadSource::Count));
            return Name(names, value);
        }
        case Value::SettingsSource: {
            constexpr const char* names[] = {
                "startup", "flag_file", "tray_on", "tray_off", "tray_menu",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(SettingsSource::Count));
            return Name(names, value);
        }
        case Value::LoaderOperationKind: {
            constexpr const char* names[] = {
                "unknown",
                "terminate_stale_loader",
                "load_local_module",
                "unload_stale_client",
                "start_service_watch",
                "start_client_sweep",
                "unknown",
                "unknown",
                "start_diagnostics",
                "read_trace_flag",
                "query_auto_start",
                "open_log_directory",
                "start_tray_timer",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(LoaderOperationKind::Count));
            return Name(names, value);
        }
        case Value::ServiceAttemptResult: {
            constexpr const char* names[] = {
                "started", "healthy", "unhealthy", "unknown", "aborted",
            };
            static_assert(std::size(names) ==
                          static_cast<std::size_t>(ServiceAttemptResult::Count));
            return Name(names, value);
        }
        case Value::ServiceStage: {
            constexpr const char* names[] = {
                "local_module", "local_export", "open_process",  "allocate",    "copy",
                "start_load",   "wait_load",    "load_exit",     "find_module", "start_init",
                "wait_init",    "init_exit",    "query_session", "recovery",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(ServiceStage::Count));
            return Name(names, value);
        }
        case Value::ServiceContractSource: {
            constexpr const char* names[] = {
                "none",
                "service_snapshot",
                "file_profile",
            };
            static_assert(std::size(names) ==
                          static_cast<std::size_t>(ServiceContractSource::Count));
            return Name(names, value);
        }
        case Value::IntegrityResult: {
            constexpr const char* names[] = {
                "not_checked",
                "ok",
                "mismatch",
                "unreadable",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(IntegrityResult::Count));
            return Name(names, value);
        }
        case Value::ServiceRecoveryStage: {
            constexpr const char* names[] = {
                "polluted_service_detected", "open_polluted_service", "terminate_polluted_service",
                "wait_for_clean_service",    "open_service",          "terminate_service",
                "wait_for_replacement",      "launch_service",
            };
            static_assert(std::size(names) ==
                          static_cast<std::size_t>(ServiceRecoveryStage::Count));
            return Name(names, value);
        }
        case Value::ClientRegResult: {
            constexpr const char* names[] = {
                "failed",
                "registered",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(ClientRegResult::Count));
            return Name(names, value);
        }
        case Value::PumpStage: {
            constexpr const char* names[] = {
                "idle",      "refresh_code_table", "register_foreground_client",
                "probe_ime", "dispatch_action",    "startup",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(PumpStage::Count));
            return Name(names, value);
        }
        case Value::HealthVerdict:
            return Verdict(value);
        case Value::LlLifecycleOp: {
            constexpr const char* names[] = {
                "create_ready_event",
                "install",
                "uninstall",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(LlLifecycleOp::Count));
            return Name(names, value);
        }
        case Value::ImeConversionResult: {
            constexpr const char* names[] = {
                "not_run",
                "failed",
                "alphanumeric",
                "native",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(ImeConversionResult::Count));
            return Name(names, value);
        }
        case Value::ImeProbeSource: {
            constexpr const char* names[] = {
                "none", "imm", "ime_window", "keyboard_layout", "default_layout",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(ImeProbeSource::Count));
            return Name(names, value);
        }
        case Value::RawOperation: {
            constexpr const char* names[] = {
                "publish", "append", "backspace", "clear", "restore",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(RawOperation::Count));
            return Name(names, value);
        }
        case Value::RawReason: {
            constexpr const char* names[] = {
                "none",
                "letter",
                "backspace",
                "foreground",
                "not_chinese",
                "caps_lock",
                "shift",
                "direct_selection",
                "legacy_selection",
                "pending_selection",
                "commit",
                "uppercase_suppressed",
                "escape",
                "non_navigation_up",
                "external_reset",
                "literal_flush",
                "modifier",
                "max_keys",
                "empty_backspace",
                "selection_up",
                "page_up",
                "alias_repeat",
                "synthetic",
                "bridge_mode",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(RawReason::Count));
            return Name(names, value);
        }
        case Value::RawKey: {
            constexpr const char* names[] = {
                "letter", "shift",     "caps_lock", "space",       "enter",
                "digit",  "backspace", "escape",    "punctuation", "other",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(RawKey::Count));
            return Name(names, value);
        }
        case Value::SelectionRoute: {
            constexpr const char* names[] = {
                "unknown",
                "direct",
                "native",
                "legacy",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(SelectionRoute::Count));
            return Name(names, value);
        }
        case Value::SyntheticActionKind: {
            constexpr const char* names[] = {
                "unknown", "direct_commit", "flush_literal", "async_key", "alias_key",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(SyntheticActionKind::Count));
            return Name(names, value);
        }
        case Value::AsyncActionKind: {
            constexpr const char* names[] = {
                "unknown",  "direct_commit",     "flush_literal", "selection_key",
                "page_key", "foreground_client", "probe_ime",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(AsyncActionKind::Count));
            return Name(names, value);
        }
        case Value::ResetOutcome: {
            constexpr const char* names[] = {
                "ignored_duplicate",  "ignored_stale_generation", "cleared_active",
                "cleared_background", "recorded_pending",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(ResetOutcome::Count));
            return Name(names, value);
        }
        case Value::IpcFailStage: {
            constexpr const char* names[] = {
                "none",     "loader_mutex_open", "loader_wait",      "mapping_open",
                "view_map", "version",           "reset_mutex_open", "service_mutex_open",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(IpcFailStage::Count));
            return Name(names, value);
        }
        case Value::IpcReadSlot: {
            constexpr const char* names[] = {
                "raw_keys",
                "cache_code",
                "candidate_ready",
                "profile",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(IpcReadSlot::Count));
            return Name(names, value);
        }
        case Value::IpcReadStatus: {
            constexpr const char* names[] = {
                "ok",
                "valid_empty",
                "busy_exhausted",
                "invalid_length",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(IpcReadStatus::Count));
            return Name(names, value);
        }
        case Value::ResetPushOutcome: {
            constexpr const char* names[] = {
                "failed", "new", "coalesced", "evicted", "stale",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(ResetPushOutcome::Count));
            return Name(names, value);
        }
        case Value::ServicePrepareStage: {
            constexpr const char* names[] = {
                "ready",
                "module_directory",
                "detect_profile",
                "verify_layout",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(ServicePrepareStage::Count));
            return Name(names, value);
        }
        case Value::HookStrategy: {
            constexpr const char* names[] = {
                "unknown",
                "paging_count_call_patch",
                "candidate_builder_detour",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(HookStrategy::Count));
            return Name(names, value);
        }
        case Value::LayoutVerifyStage: {
            constexpr const char* names[] = {
                "none",          "executable_section",
                "detour_bounds", "detour_bytes",
                "paging_site",   "unknown",
                "unknown",       "unknown",
                "unknown",       "unknown",
                "unknown",       "input_state",
                "assign_wide",   "build_syllables",
                "make_phrase",   "insert_candidate",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(LayoutVerifyStage::Count));
            return Name(names, value);
        }
        case Value::ServiceInstallStage: {
            constexpr const char* names[] = {
                "not_run",         "original_bytes", "allocation",       "relay_protection",
                "site_protection", "pin_module",     "compare_original", "installed",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(ServiceInstallStage::Count));
            return Name(names, value);
        }
        case Value::IntegrityStage: {
            constexpr const char* names[] = {
                "not_run",       "open_process", "read_site", "verify_site",
                "resolve_relay", "verify_relay", "intact",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(IntegrityStage::Count));
            return Name(names, value);
        }
        case Value::IntegrityObserver: {
            constexpr const char* names[] = {
                "service",
                "loader",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(IntegrityObserver::Count));
            return Name(names, value);
        }
        case Value::SkipReason: {
            constexpr const char* names[] = {
                "none",   "no_control",   "insert_disabled",     "unverified",
                "no_raw", "seqlock_busy", "no_native_input",     "no_plan",
                "dedup",  "reentry",      "paging_other_result",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(SkipReason::Count));
            return Name(names, value);
        }
        case Value::ClientMessageClass: {
            constexpr const char* names[] = {
                "none",
                "key",
                "focus",
                "ime_start_composition",
                "ime_end_composition",
                "ime_composition",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(ClientMessageClass::Count));
            return Name(names, value);
        }
        case Value::ClientInterfaceStage: {
            constexpr const char* names[] = {
                "installed",     "missing_module", "missing_import",   "import_replaced",
                "bytes_changed", "protect",        "compare_exchange", "restore_protect",
            };
            static_assert(std::size(names) ==
                          static_cast<std::size_t>(ClientInterfaceStage::Count));
            return Name(names, value);
        }
        case Value::ClientUninstallSource: {
            constexpr const char* names[] = {
                "dll_detach",
                "stale_thread",
                "loader_shutdown",
                "not_input_scenario",
            };
            static_assert(std::size(names) ==
                          static_cast<std::size_t>(ClientUninstallSource::Count));
            return Name(names, value);
        }
        case Value::ProbeResultCode: {
            constexpr const char* names[] = {
                "not_run",
                "active",
                "inactive",
                "unknown",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(ProbeResultCode::Count));
            return Name(names, value);
        }
        case Value::TsfProbeStage: {
            constexpr const char* names[] = {
                "complete",
                "initialize_apartment",
                "create_thread_manager",
                "get_focus",
                "get_top",
                "query_composition_services",
                "enumerate_compositions",
                "next_composition",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(TsfProbeStage::Count));
            return Name(names, value);
        }
        case Value::BridgeRoute: {
            constexpr const char* names[] = {
                "unknown",
                "sync",
                "cancel_empty_raw",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(BridgeRoute::Count));
            return Name(names, value);
        }
        case Value::BridgeEchoSource: {
            constexpr const char* names[] = {
                "native",
                "alias",
                "bridge_session",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(BridgeEchoSource::Count));
            return Name(names, value);
        }
        case Value::BridgeSyncReason: {
            constexpr const char* names[] = {
                "empty_target",   "empty_actual", "generation_changed", "delta", "backspace",
                "target_changed", "drift",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(BridgeSyncReason::Count));
            return Name(names, value);
        }
        case Value::BridgeResetReason: {
            constexpr const char* names[] = {
                "unknown",
                "commit_or_cancel",
                "composition_ended",
            };
            static_assert(std::size(names) == static_cast<std::size_t>(BridgeResetReason::Count));
            return Name(names, value);
        }
        default:
            return std::to_string(value);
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
            case '\r':
                out += "\\r";
                break;
            case '\n':
                out += "\\n";
                break;
            case '\t':
                out += "\\t";
                break;
            case '\\':
                out += "\\\\";
                break;
            case '"':
                out += "\\\"";
                break;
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
    if (gmtime_s(&utc, &time) != 0) {
        return "na";
    }
#else
    if (!gmtime_r(&time, &utc)) {
        return "na";
    }
#endif
    char date[32]{};
    if (!std::strftime(date, sizeof(date), filename ? "%Y%m%dT%H%M%S" : "%Y-%m-%dT%H:%M:%S",
                       &utc)) {
        return "na";
    }
    char suffix[16]{};
    std::snprintf(suffix, sizeof(suffix), filename ? "%06dZ" : ".%06dZ",
                  static_cast<int>(fraction));
    return std::string(date) + suffix;
}

std::string FormatDiagEvent(const DiagEvent& event, const DiagClock& clock,
                            const DiagSessionPaths* paths) {
    const auto delta = static_cast<long double>(event.qpc_ticks) - clock.qpc_origin;
    const auto micros = clock.qpc_frequency ? delta * 1000000 / clock.qpc_frequency : 0;
    const auto utc = static_cast<long double>(clock.unix_origin_us) + micros;
    const auto valid_time =
        utc >= static_cast<long double>(INT64_MIN) && utc < static_cast<long double>(INT64_MAX);
    std::string out = valid_time ? FormatDiagUtc(static_cast<std::int64_t>(utc)) : "na";
    if (micros >= static_cast<long double>(INT64_MIN) &&
        micros < static_cast<long double>(INT64_MAX)) {
        Number(out, "qpc_us", static_cast<std::int64_t>(micros));
    } else {
        Append(out, "qpc_us", "na");
    }
    Number(out, "session", event.session_id);
    Number(out, "pid", event.pid);
    Number(out, "tid", event.tid);
    Number(out, "started", event.process_creation_time);
    constexpr const char* roles[] = {
        "loader",
        "service",
        "client",
    };
    static_assert(std::size(roles) == static_cast<std::size_t>(DiagRole::Count));
    constexpr const char* levels[] = {
        "ERROR",
        "WARN",
        "INFO",
        "TRACE",
    };
    static_assert(std::size(levels) == static_cast<std::size_t>(DiagLevel::Count));
    const auto id = static_cast<unsigned>(event.event_id);
    Append(out, "role", Name(roles, static_cast<unsigned>(event.role)));
    Append(out, "level", Name(levels, static_cast<unsigned>(event.level)));
    Append(out, "event", id < std::size(kSchemas) ? kSchemas[id].name : "unknown");
    Number(out, "seq", event.producer_seq);
    Number(out, "cfg", event.config_epoch);
    if (event.flags & kDiagFlagDeferred) {
        Append(out, "deferred", "1");
    }
    if (id < std::size(kSchemas)) {
        for (unsigned i = 0; i < std::size(event.args) && kSchemas[id].fields[i].name; ++i) {
            const auto& field = kSchemas[id].fields[i];
            Append(out, field.name, FormatValue(field.value, event.args[i]));
        }
    }
    if (paths && event.role == DiagRole::Loader && event.event_id == DiagEventId::SessionStart) {
        Append(out, "app_dir",
               paths->app_directory.empty() ? "na" : EscapeDiagValue(paths->app_directory));
        Append(out, "payload_dir",
               paths->payload_directory.empty() ? "na" : EscapeDiagValue(paths->payload_directory));
        Append(out, "scheme_path",
               paths->scheme_path.empty() ? "na" : EscapeDiagValue(paths->scheme_path));
    }
    return out + '\n';
}

std::string FormatDiagManifest(const DiagManifest& m) {
    std::string out = "schema=" + std::to_string(kDiagSchema);
    Number(out, "build", kDiagBuild);
    Number(out, "protocol", kIpcProtocolVersion);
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
    Number(out, "missing_roles", kDiagAllRolesMask & ~m.observed_roles);
    Number(out, "cfg", m.config_epoch);
    Number(out, "trace_enabled", m.trace_enabled);
    Number(out, "write_error", m.write_error);
    Number(out, "registered_hosts", m.registered_hosts);
    Number(out, "reported_hosts", m.reported_hosts);
    Number(out, "service_pid", m.service_pid);
    Number(out, "service_creation", m.service_creation);
    Append(out, "app_dir",
           m.paths.app_directory.empty() ? "na" : EscapeDiagValue(m.paths.app_directory));
    Append(out, "payload_dir",
           m.paths.payload_directory.empty() ? "na" : EscapeDiagValue(m.paths.payload_directory));
    Append(out, "scheme_path",
           m.paths.scheme_path.empty() ? "na" : EscapeDiagValue(m.paths.scheme_path));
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
