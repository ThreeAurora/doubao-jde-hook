#pragma once

#include "core/diag_health.h"

#include <string>
#include <string_view>

namespace doubao_table::core {

struct DiagClock {
    std::uint64_t qpc_origin;
    std::uint64_t qpc_frequency;
    std::int64_t unix_origin_us;
};

// Only Loader supplies these pre-redacted local application paths.
struct DiagSessionPaths {
    std::string app_directory;
    std::string payload_directory;
    std::string scheme_path;
};

struct DiagManifest {
    std::uint64_t session_id;
    DiagClock clock;
    std::uint64_t trigger_qpc;
    std::uint64_t first_qpc;
    std::uint64_t last_qpc;
    std::uint64_t records;
    std::uint64_t overwritten;
    std::uint64_t drop_busy;
    std::uint64_t drop_local;
    std::uint64_t drop_writer;
    std::uint64_t stranded_slots;
    std::uint32_t observed_roles;
    std::uint32_t config_epoch;
    std::uint32_t write_error;
    HealthVerdict trigger_reason;
    bool manual;
    bool trace_enabled;
    std::uint32_t registered_hosts;
    std::uint32_t reported_hosts;
    std::uint32_t service_pid;
    std::uint64_t service_creation;
    DiagSessionPaths paths;
};

std::string EscapeDiagValue(std::string_view value);
std::string FormatDiagUtc(std::int64_t unix_us, bool filename = false);
std::string FormatDiagEvent(const DiagEvent& event, const DiagClock& clock,
                            const DiagSessionPaths* paths = nullptr);
std::string FormatDiagManifest(const DiagManifest& manifest);
std::string FormatDiagHealth(const HealthSnapshot& snapshot, HealthDecision decision);

}  // namespace doubao_table::core
