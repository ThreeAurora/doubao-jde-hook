#pragma once

#include <cstdint>
#include <type_traits>

namespace doubao_table::core {

enum class DiagRole : std::uint8_t { Loader, Service, Client };
enum class DiagLevel : std::uint8_t { Error, Warn, Info, Trace };
enum class DiagEventId : std::uint16_t {
    SessionStart, SessionEnd, PayloadResolve, SettingsEffective, IpcOwnerStart,
    LoaderOperation, ServiceInventory, ServiceInstanceChange, ServiceAttempt,
    ServiceStageResult, ServiceHealthCheck, ServiceUnsupported, ServiceRecovery,
    ClientRegistration, PumpTick, PumpGap, WatchTick, HealthSample, LlLifecycle, LlSlow,
    ForegroundChange, RawSlotChange, ImeProbe, RawChange, RawDecision, KeyStateChange,
    CacheWait, SelectionDecision, SyntheticInput, AsyncAction, ResetApply,
    IpcViewResult, IpcReadResult, ResetRequest, ResetPush, ResetDrain, ResetRepair,
    DiagTransport, DiagCoverage, ServicePrepare, LayoutVerify, ServiceInstallResult,
    ServiceIntegrity, CandidateCallback, CandidateSkip, DictionaryState, PipelineResult,
    CandidateDedup, CandidateInsertResult, CandidateAck, CacheAck, ClientSeen, ClientMessage,
    ClientInterfaceState, ClientUninstall, CompositionProbe, CompositionTransition,
    CompositionResetLink, BridgeKeyResult, BridgeEcho, BridgeSync, BridgeSessionReset,
    Count
};

enum class RawReason : std::uint8_t {
    None, Letter, Backspace, Foreground, NotChinese, CapsLock, Shift, DirectSelection,
    LegacySelection, PendingSelection, Commit, UppercaseSuppressed, Escape,
    NonNavigationUp, ExternalReset, LiteralFlush, Modifier, MaxKeys, EmptyBackspace,
    SelectionUp, PageUp, AliasRepeat, Synthetic, BridgeMode
};
enum class RawOperation : std::uint8_t { Publish, Append, Backspace, Clear, Restore };
enum class SkipReason : std::uint8_t {
    None, NoControl, InsertDisabled, Unverified, NoRaw, SeqlockBusy, NoNativeInput,
    NoPlan, Dedup, Reentry, PagingOtherResult
};
enum class IpcFailStage : std::uint8_t {
    None, LoaderMutexOpen, LoaderWait, MappingOpen, ViewMap, Version, ResetMutexOpen, ServiceMutexOpen
};
enum class IpcReadStatus : std::uint8_t { Ok, ValidEmpty, BusyExhausted, InvalidLength };
enum class ProbeResultCode : std::uint8_t { NotRun, Active, Inactive, Unknown };
enum class HealthVerdict : std::uint8_t {
    Unknown, Healthy, Idle, Disabled, PumpStall, LlSilent, ServiceSilent, NoInsert,
    ServiceChanged, Count
};
enum class ServiceStage : std::uint8_t {
    LocalModule, LocalExport, OpenProcess, Allocate, Copy, StartLoad, WaitLoad,
    LoadExit, FindModule, StartInit, WaitInit, InitExit, QuerySession, Recovery
};

inline constexpr std::uint16_t kDiagSchema = 1;
inline constexpr std::uint32_t kDiagBuild = 0x0802;
inline constexpr std::uint16_t kDiagFlagDeferred = 1;
inline constexpr std::uint16_t kDiagFlagFlightOnly = 2;
inline constexpr std::uint16_t kDiagFlagTraceEnabled = 4;
inline constexpr std::uint64_t kDiagNa = UINT64_MAX;
inline constexpr std::uint64_t kDiagNotRun = UINT64_MAX - 1;

struct alignas(8) DiagEvent {
    std::uint64_t qpc_ticks;
    std::uint64_t producer_seq;
    std::uint64_t session_id;
    std::uint64_t process_creation_time;
    std::uint32_t pid;
    std::uint32_t tid;
    DiagEventId event_id;
    DiagRole role;
    DiagLevel level;
    std::uint16_t flags;
    std::uint16_t reserved;
    std::uint32_t config_epoch;
    // Event-specific arg0..arg7, named by the formatter's fixed schema.
    std::uint64_t args[8];
};

static_assert(std::is_trivially_copyable_v<DiagEvent>);
static_assert(sizeof(DiagEvent) == 120 && alignof(DiagEvent) == 8);

inline bool ValidDiagEvent(const DiagEvent& event) noexcept {
    return event.event_id < DiagEventId::Count && event.role <= DiagRole::Client &&
           event.level <= DiagLevel::Trace;
}

}  // namespace doubao_table::core
