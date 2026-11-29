#include "common/log.h"

#ifdef _WIN32
#include "ipc/control_block.h"

#include <algorithm>
#include <iterator>

namespace doubao_table::common {
namespace {

constexpr std::size_t kPendingCapacity = 32;
constexpr unsigned kPendingScanBudget = 8;
constexpr unsigned kPendingFlushBudget = 2;
constexpr unsigned kLoaderFlushPasses = kPendingCapacity / kPendingFlushBudget;

core::DiagSlots<kPendingCapacity> g_pending{};
alignas(8) volatile LONG64 g_sequence = 0;
alignas(8) volatile LONG64 g_creation_time = 0;
alignas(8) volatile LONG64 g_view_state[static_cast<std::size_t>(core::DiagRole::Count)]{};
volatile LONG g_reported_drops = 0;
std::uint32_t g_flush_cursor = 0;

core::DiagEvent MakeEvent(core::DiagRole role, core::DiagEventId id, core::DiagLevel level,
                          DiagFields fields, std::uint16_t flags) noexcept {
    core::DiagEvent event{};
    event.qpc_ticks = QueryQpcNow();
    event.producer_seq = InterlockedIncrement64(&g_sequence);
    event.process_creation_time = ipc::ReadLong64(g_creation_time);
    event.pid = GetCurrentProcessId();
    event.tid = GetCurrentThreadId();
    event.event_id = id;
    event.role = role;
    event.level = level;
    event.flags = flags;
    const auto count = (std::min)(fields.size(), std::size(event.args));
    std::copy_n(fields.begin(), count, event.args);
    std::fill(event.args + count, std::end(event.args), core::kDiagNa);
    return event;
}

template <class Endpoint>
void FlushPending(const Endpoint& endpoint) noexcept {
    const auto first = core::diag_atomic::FetchAdd(g_flush_cursor, kPendingScanBudget);
    unsigned flushed = 0;
    // Bound both the scan and the number of shared pool submissions.
    for (unsigned offset = 0; offset < kPendingScanBudget && flushed < kPendingFlushBudget;
         ++offset) {
        auto& slot = g_pending.slots[(first + offset) % kPendingCapacity];
        core::DiagEvent event;
        if (g_pending.TryPop(slot, event)) {
            event.flags |= core::kDiagFlagDeferred;
            if (!event.process_creation_time) {
                event.process_creation_time = ipc::ReadLong64(g_creation_time);
            }
            endpoint.TryEmitDiag(event);
            ++flushed;
        }
    }
}

}  // namespace

std::uint64_t QueryQpcNow() noexcept {
    DiagLastErrorGuard guard;
    return ipc::IpcClockNow();
}

std::uint64_t QpcElapsedUs(std::uint64_t start, std::uint64_t end,
                           std::uint64_t frequency) noexcept {
    if (!frequency || end < start) {
        return 0;
    }
    const auto delta = end - start;
    return (delta / frequency) * 1000000 + (delta % frequency) * 1000000 / frequency;
}

std::uint64_t ProcessCreationTime() noexcept {
    DiagLastErrorGuard guard;
    const auto cached = static_cast<std::uint64_t>(ipc::ReadLong64(g_creation_time));
    if (cached) {
        return cached;
    }
    FILETIME birth{}, exit{}, kernel{}, user{};
    if (!GetProcessTimes(GetCurrentProcess(), &birth, &exit, &kernel, &user)) {
        return 0;
    }
    const auto value =
        (static_cast<std::uint64_t>(birth.dwHighDateTime) << 32) | birth.dwLowDateTime;
    InterlockedExchange64(&g_creation_time, static_cast<LONG64>(value));
    return value;
}

std::uint64_t DiagWindowId(std::uint64_t window, std::uint64_t session) noexcept {
    if (!window) {
        return 0;
    }
    auto value = window ^ session;
    value = (value ^ (value >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    value = (value ^ (value >> 27)) * UINT64_C(0x94d049bb133111eb);
    return value ^ (value >> 31);
}

void BufferDiagEvent(core::DiagRole role, core::DiagEventId id, core::DiagLevel level,
                     DiagFields fields) noexcept {
    DiagLastErrorGuard guard;
    g_pending.TryPush(MakeEvent(role, id, level, fields, 0));
}

void EmitDiagEvent(const ipc::ControlOwner* owner, core::DiagEventId id, core::DiagLevel level,
                   DiagFields fields, std::uint16_t flags) noexcept {
    DiagLastErrorGuard guard;
    if (owner && *owner) {
        if (level != core::DiagLevel::Trace || owner->TraceEnabled()) {
            owner->TryEmitDiag(MakeEvent(core::DiagRole::Loader, id, level, fields, flags));
        }
    } else if (level != core::DiagLevel::Trace) {
        g_pending.TryPush(MakeEvent(core::DiagRole::Loader, id, level, fields, flags));
    }
}

void EmitDiagEvent(const ipc::ControlView& view, core::DiagRole role, core::DiagEventId id,
                   core::DiagLevel level, DiagFields fields, std::uint16_t flags) noexcept {
    DiagLastErrorGuard guard;
    if (view) {
        if (level != core::DiagLevel::Trace || view.trace_enabled()) {
            view.TryEmitDiag(MakeEvent(role, id, level, fields, flags));
        }
    } else if (level <= core::DiagLevel::Warn) {
        g_pending.TryPush(MakeEvent(role, id, level, fields, flags));
    }
}

void ObserveDiagView(const ipc::ControlView& view, core::DiagRole role) noexcept {
    DiagLastErrorGuard guard;
    if (view) {
        ProcessCreationTime();
    }
    const auto& result = view.view_result();
    const auto stage = DiagCode(result.stage);
    constexpr unsigned kErrorShift = 8;
    constexpr unsigned kSessionShift = 40;
    constexpr std::uint64_t kSessionMask = 0xffffff;
    const auto key = static_cast<LONG64>(1 + stage + (DiagCode(result.error) << kErrorShift) +
                                         ((view.session_id() & kSessionMask) << kSessionShift));
    auto& old = g_view_state[static_cast<unsigned>(role)];
    if (ipc::ReadLong64(old) != key && InterlockedExchange64(&old, key) != key) {
        EmitDiagEvent(view, role, core::DiagEventId::IpcViewResult,
                      result.stage != core::IpcFailStage::None ? core::DiagLevel::Warn
                                                               : core::DiagLevel::Info,
                      {stage, result.error, result.wait, DiagCode(result.version),
                       sizeof(ipc::ControlBlock), static_cast<bool>(view), view.CanPushReset()});
    }
    if (view.TakeDiagFlush()) {
        const auto previous = static_cast<std::uint32_t>(ipc::ReadLong(g_reported_drops));
        const auto drops = g_pending.Drops();
        LONG delta = 0;
        if (drops != previous && InterlockedCompareExchange(
                                     &g_reported_drops, static_cast<LONG>(drops),
                                     static_cast<LONG>(previous)) == static_cast<LONG>(previous)) {
            delta = static_cast<LONG>(drops - previous);
        }
        view.NoteDiagCoverage(role, delta);
        FlushPending(view);
    }
}

void FlushLoaderDiagnostics(const ipc::ControlOwner& owner) noexcept {
    DiagLastErrorGuard guard;
    ProcessCreationTime();
    for (unsigned pass = 0; pass < kLoaderFlushPasses; ++pass) {
        FlushPending(owner);
    }
    InterlockedAdd(&owner.state()->diag_drop_local, static_cast<LONG>(g_pending.Drops()));
}

}  // namespace doubao_table::common
#endif
