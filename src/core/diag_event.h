#pragma once

#include <cstddef>
#include <cstdint>
#include <type_traits>

namespace doubao_table::core {

enum class DiagRole : std::uint8_t {
    Loader,
    Service,
    Client,
    Count,
};

enum class DiagLevel : std::uint8_t {
    Error,
    Warn,
    Info,
    Trace,
    Count,
};

enum class DiagEventId : std::uint16_t {
    SessionStart,
    SessionEnd,
    PayloadResolve,
    SettingsEffective,
    IpcOwnerStart,
    LoaderOperation,
    ServiceInventory,
    ServiceInstanceChange,
    ServiceAttempt,
    ServiceStageResult,
    ServiceHealthCheck,
    ServiceUnsupported,
    ServiceRecovery,
    ClientRegistration,
    PumpTick,
    PumpGap,
    WatchTick,
    HealthSample,
    LlLifecycle,
    LlSlow,
    ForegroundChange,
    RawSlotChange,
    ImeProbe,
    RawChange,
    RawDecision,
    KeyStateChange,
    CacheWait,
    SelectionDecision,
    SyntheticInput,
    AsyncAction,
    ResetApply,
    IpcViewResult,
    IpcReadResult,
    ResetRequest,
    ResetPush,
    ResetDrain,
    ResetRepair,
    DiagTransport,
    DiagCoverage,
    ServicePrepare,
    LayoutVerify,
    ServiceInstallResult,
    ServiceIntegrity,
    CandidateCallback,
    CandidateSkip,
    DictionaryState,
    PipelineResult,
    CandidateDedup,
    CandidateInsertResult,
    CandidateAck,
    CacheAck,
    ClientSeen,
    ClientMessage,
    ClientInterfaceState,
    ClientUninstall,
    CompositionProbe,
    CompositionTransition,
    CompositionResetLink,
    BridgeKeyResult,
    BridgeEcho,
    BridgeSync,
    BridgeSessionReset,
    ScenarioChange,
    ImeModeChange,
    CapsResync,
    CommitText,
    RawText,
    LlKey,
    SpaceGate,
    Count,
};

// Diagnostic category values are transported as integers. Preserve existing assignments.
enum class RawReason : std::uint8_t {
    None,
    Letter,
    Backspace,
    Foreground,
    NotChinese,
    CapsLock,
    Shift,
    DirectSelection,
    LegacySelection,
    PendingSelection,
    Commit,
    UppercaseSuppressed,
    Escape,
    NonNavigationUp,
    ExternalReset,
    LiteralFlush,
    Modifier,
    MaxKeys,
    EmptyBackspace,
    SelectionUp,
    PageUp,
    AliasRepeat,
    Synthetic,
    BridgeMode,
    Count,
};

enum class RawOperation : std::uint8_t {
    Publish,
    Append,
    Backspace,
    Clear,
    Restore,
    Count,
};

enum class SkipReason : std::uint8_t {
    None,
    NoControl,
    InsertDisabled,
    Unverified,
    NoRaw,
    SeqlockBusy,
    NoNativeInput,
    NoPlan,
    Dedup,
    Reentry,
    PagingOtherResult,
    Count,
};

enum class IpcFailStage : std::uint8_t {
    None,
    LoaderMutexOpen,
    LoaderWait,
    MappingOpen,
    ViewMap,
    Version,
    ResetMutexOpen,
    ServiceMutexOpen,
    Count,
};

enum class IpcReadStatus : std::uint8_t {
    Ok,
    ValidEmpty,
    BusyExhausted,
    InvalidLength,
    Count,
};

enum class ProbeResultCode : std::uint8_t {
    NotRun,
    Active,
    Inactive,
    Unknown,
    Count,
};

enum class HealthVerdict : std::uint8_t {
    Unknown,
    Healthy,
    Idle,
    Disabled,
    PumpStall,
    LlSilent,
    ServiceSilent,
    NoInsert,
    ServiceChanged,
    Count,
};

enum class ServiceStage : std::uint8_t {
    LocalModule,
    LocalExport,
    OpenProcess,
    Allocate,
    Copy,
    StartLoad,
    WaitLoad,
    LoadExit,
    FindModule,
    StartInit,
    WaitInit,
    InitExit,
    QuerySession,
    Recovery,
    Count,
};

enum class LoaderOperationKind : std::uint8_t {
    TerminateStaleLoader = 1,
    LoadLocalModule,
    UnloadStaleClient,
    StartServiceWatch,
    StartClientSweep,
    StartDiagnostics = 8,
    ReadTraceFlag,
    QueryAutoStart,
    OpenLogDirectory,
    StartTrayTimer,
    Count,
};

enum class ServiceRecoveryStage : std::uint8_t {
    PollutedServiceDetected,
    OpenPollutedService,
    TerminatePollutedService,
    WaitForCleanService,
    OpenSelectedService,
    TerminateService,
    WaitForReplacement,
    LaunchService,
    Count,
};

enum class LlLifecycleOp : std::uint8_t {
    CreateReadyEvent,
    Install,
    Uninstall,
    Count,
};

enum class PumpStage : std::uint8_t {
    Idle,
    RefreshCodeTable,
    RegisterForegroundClient,
    ProbeIme,
    DispatchAction,
    Startup,
    Count,
};

enum class SelectionRoute : std::uint8_t {
    Direct = 1,
    Native,
    Legacy,
    Count,
};

enum class AsyncActionKind : std::uint8_t {
    DirectCommit = 1,
    FlushLiteral,
    SelectionKey,
    PageKey,
    ForegroundClient,
    ProbeIme,
    Count,
};

enum class SettingsSource : std::uint8_t {
    Startup,
    FlagFile,
    TrayOn,
    TrayOff,
    TrayMenu,
    Count,
};

enum class IpcReadSlot : std::uint8_t {
    RawKeys,
    CacheCode,
    CandidateReadyCode,
    Profile,
    Count,
};

enum class ImeProbeSource : std::uint8_t {
    None,
    Imm,
    ImeWindow,
    KeyboardLayout,
    DefaultLayout,
    Count,
};

enum class ImeConversionResult : std::uint8_t {
    NotRun,
    Failed,
    Alphanumeric,
    Native,
    Count,
};

enum class ServicePrepareStage : std::uint8_t {
    Ready,
    ModuleDirectory,
    DetectProfile,
    VerifyLayout,
    Count,
};

enum class LayoutVerifyStage : std::uint8_t {
    None,
    ExecutableSection,
    DetourBounds,
    DetourBytes,
    PagingSite,
    InputState = 11,
    AssignWide,
    BuildSyllables,
    MakePhrase,
    InsertCandidate,
    Count,
};

enum class ServiceInstallStage : unsigned {
    NotRun,
    OriginalBytes,
    Allocation,
    RelayProtection,
    SiteProtection,
    PinModule,
    CompareOriginal,
    Installed,
    Count,
};

enum class IntegrityObserver : std::uint8_t {
    Service,
    Loader,
    Count,
};

enum class IntegrityStage : std::uint8_t {
    NotRun,
    OpenProcess,
    ReadSite,
    VerifySite,
    ResolveRelay,
    VerifyRelay,
    Intact,
    Count,
};

enum class IntegrityResult : std::uint8_t {
    NotChecked,
    Ok,
    Mismatch,
    Unreadable,
    Count,
};

enum class ServiceContractSource : std::uint8_t {
    None,
    ServiceSnapshot,
    FileProfile,
    Count,
};

enum class ServiceAttemptResult : std::uint8_t {
    Started,
    Healthy,
    Unhealthy,
    Aborted = 4,
    Count,
};

enum class ClientMessageClass : std::uint8_t {
    None,
    Key,
    Focus,
    ImeStartComposition,
    ImeEndComposition,
    ImeComposition,
    Count,
};

enum class ClientUninstallSource : std::uint8_t {
    DllDetach,
    StaleThread,
    LoaderShutdown,
    NotInputScenario,
    Count,
};

enum class ClientInterfaceStage : std::uint8_t {
    Installed,
    MissingModule,
    MissingImport,
    ImportReplaced,
    BytesChanged,
    Protect,
    CompareExchange,
    RestoreProtect,
    Count,
};

enum class TsfProbeStage : std::uint8_t {
    Complete,
    InitializeApartment,
    CreateThreadManager,
    GetFocus,
    GetTop,
    QueryCompositionServices,
    EnumerateCompositions,
    NextComposition,
    Count,
};

enum class BridgeRoute : std::uint8_t {
    Sync = 1,
    CancelEmptyRaw,
    Count,
};

enum class BridgeEchoSource : std::uint8_t {
    Native,
    Alias,
    BridgeSession,
    Count,
};

enum class BridgeResetReason : std::uint8_t {
    CommitOrCancel = 1,
    CompositionEnded,
    Count,
};

enum class SyntheticActionKind : std::uint8_t {
    DirectCommit = 1,
    FlushLiteral,
    AsyncKey,
    AliasKey,
    Count,
};

enum class ClientRegResult : std::uint8_t {
    Failed,
    Registered,
    Count,
};

enum class PayloadSource : std::uint8_t {
    Unknown,
    SideBySide,
    SingleFile,
    EmbeddedDll,
    Count,
};

enum class HookStrategy : int {
    Unknown,
    PagingCountCallPatch,
    CandidateBuilderDetour,
    Count,
};

inline constexpr std::uint32_t kIpcProtocolVersion = 9;

constexpr std::uint32_t DiagRoleBit(DiagRole role) noexcept {
    return 1u << static_cast<unsigned>(role);
}

inline constexpr std::uint32_t kDiagAllRolesMask =
    DiagRoleBit(DiagRole::Loader) | DiagRoleBit(DiagRole::Service) | DiagRoleBit(DiagRole::Client);

namespace DictionaryChangeMask {
inline constexpr unsigned kIndexLoaded = 1u << 0;
inline constexpr unsigned kIndexLoadFailed = 1u << 1;
inline constexpr unsigned kIndexMissing = 1u << 2;
inline constexpr unsigned kMainStateChanged = 1u << 3;
inline constexpr unsigned kAuxCountChanged = 1u << 4;
inline constexpr unsigned kMainReloadFailed = 1u << 5;
inline constexpr unsigned kAuxReloadFailed = 1u << 6;
inline constexpr unsigned kReloadStatusChanged = 1u << 7;
}  // namespace DictionaryChangeMask

namespace KeyStateBits {
inline constexpr unsigned kCapsLock = 1u << 0;
inline constexpr unsigned kCapsKeyDown = 1u << 1;
inline constexpr unsigned kSelectionPending = 1u << 2;
inline constexpr unsigned kAliasKeyDown = 1u << 3;
inline constexpr unsigned kSemicolonIntercepted = 1u << 4;
inline constexpr unsigned kApostropheIntercepted = 1u << 5;
inline constexpr unsigned kTabUpSuppressed = 1u << 6;
}  // namespace KeyStateBits

namespace ClientModuleMask {
inline constexpr unsigned kCore = 1u << 0;
inline constexpr unsigned kRpc = 1u << 1;
inline constexpr unsigned kAll = kCore | kRpc;
}  // namespace ClientModuleMask

namespace ClientImportMask {
inline constexpr unsigned kKeyDown = 1u << 0;
inline constexpr unsigned kKeyUp = 1u << 1;
inline constexpr unsigned kKeyEvent = 1u << 2;
inline constexpr unsigned kGetComposition = 1u << 3;
inline constexpr unsigned kAll = kKeyDown | kKeyUp | kKeyEvent | kGetComposition;
}  // namespace ClientImportMask

namespace BridgeActionMask {
inline constexpr unsigned kCancel = 1u << 0;
inline constexpr unsigned kGenerationChanged = 1u << 1;
inline constexpr unsigned kBackspace = 1u << 2;
inline constexpr unsigned kRawDisplay = 1u << 3;
inline constexpr unsigned kFullReplay = 1u << 4;
inline constexpr unsigned kEmptyActual = 1u << 5;
inline constexpr unsigned kDrift = 1u << 6;
inline constexpr unsigned kReportAtInfo = kCancel | kGenerationChanged | kBackspace | kFullReplay;
}  // namespace BridgeActionMask

namespace CandidateDedupMask {
inline constexpr unsigned kResult = 1u << 0;
inline constexpr unsigned kCode = 1u << 1;
inline constexpr unsigned kFirstCandidate = 1u << 2;
inline constexpr unsigned kIndexInRange = 1u << 3;
inline constexpr unsigned kCandidateAtIndex = 1u << 4;
inline constexpr unsigned kAll =
    kResult | kCode | kFirstCandidate | kIndexInRange | kCandidateAtIndex;
}  // namespace CandidateDedupMask

namespace SettingsFeatureMask {
inline constexpr unsigned kInsertEnabled = 1u << 0;
inline constexpr unsigned kSingleChar = 1u << 1;
inline constexpr unsigned kAliases = 1u << 2;
inline constexpr unsigned kBridge = 1u << 3;
}  // namespace SettingsFeatureMask

namespace PayloadFileMask {
inline constexpr unsigned kHookDll = 1u << 0;
inline constexpr unsigned kCodeTable = 1u << 1;
inline constexpr unsigned kAuxTable = 1u << 2;
}  // namespace PayloadFileMask

namespace IpcSecurityMask {
inline constexpr unsigned kMutex = 1u << 0;
inline constexpr unsigned kMapping = 1u << 1;
}  // namespace IpcSecurityMask

// Field positions in the diagnostic transport for events consumed by the Collector.
struct CandidateCallbackArgs {
    static constexpr std::size_t kCallbackId = 0;
    static constexpr std::size_t kIpcOk = 4;
};

struct CandidateInsertArgs {
    static constexpr std::size_t kInserted = 6;
};

struct CandidateAckArgs {
    static constexpr std::size_t kExitReason = 3;
};

struct ClientRegistrationArgs {
    static constexpr std::size_t kTargetPid = 0;
    static constexpr std::size_t kResult = 4;
};

struct ServiceInstallArgs {
    static constexpr std::size_t kWin32Error = 1;
};

inline constexpr std::uint16_t kDiagSchema = 1;
inline constexpr std::uint32_t kDiagBuild = 0x0802;
inline constexpr std::uint16_t kDiagFlagDeferred = 1;
inline constexpr std::uint16_t kDiagFlagFlightOnly = 2;
inline constexpr std::uint16_t kDiagFlagTraceEnabled = 4;
inline constexpr std::uint64_t kDiagNa = UINT64_MAX;
inline constexpr std::uint64_t kDiagNotRun = UINT64_MAX - 1;
inline constexpr std::size_t kDiagEventArgCount = 8;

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
    std::uint64_t args[kDiagEventArgCount];
};

static_assert(std::is_trivially_copyable_v<DiagEvent>);
static_assert(sizeof(DiagEvent) == 120 && alignof(DiagEvent) == 8);

inline bool ValidDiagEvent(const DiagEvent& event) noexcept {
    return event.event_id < DiagEventId::Count && event.role < DiagRole::Count &&
           event.level < DiagLevel::Count;
}

}  // namespace doubao_table::core
