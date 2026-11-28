#pragma once

#include "core/diag_event.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <tuple>
#include <vector>

#ifdef _WIN32
#include <intrin.h>
#endif

namespace doubao_table::core {

namespace diag_atomic {
// The storage is a fixed-width integer in the shared ABI. All accesses after
// publication use full-barrier Windows interlocked operations or host atomics.
inline std::uint32_t CompareExchange(std::uint32_t& word, std::uint32_t value,
                                     std::uint32_t expected) noexcept {
#ifdef _WIN32
    return static_cast<std::uint32_t>(
        _InterlockedCompareExchange(reinterpret_cast<volatile long*>(&word),
                                    static_cast<long>(value), static_cast<long>(expected)));
#else
    __atomic_compare_exchange_n(&word, &expected, value, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    return expected;
#endif
}
inline std::uint32_t Load(const std::uint32_t& word) noexcept {
#ifdef _WIN32
    return CompareExchange(const_cast<std::uint32_t&>(word), 0, 0);
#else
    return __atomic_load_n(&word, __ATOMIC_ACQUIRE);
#endif
}
inline void Store(std::uint32_t& word, std::uint32_t value) noexcept {
#ifdef _WIN32
    _InterlockedExchange(reinterpret_cast<volatile long*>(&word), static_cast<long>(value));
#else
    __atomic_store_n(&word, value, __ATOMIC_RELEASE);
#endif
}
inline std::uint32_t FetchAdd(std::uint32_t& word, std::uint32_t value) noexcept {
#ifdef _WIN32
    return static_cast<std::uint32_t>(
        _InterlockedExchangeAdd(reinterpret_cast<volatile long*>(&word), static_cast<long>(value)));
#else
    return __atomic_fetch_add(&word, value, __ATOMIC_RELAXED);
#endif
}
}  // namespace diag_atomic

enum DiagSlotState : std::uint32_t {
    Free,
    Writing,
    Ready,
    Reading
};
struct DiagSlot {
    std::uint32_t state;
    std::uint32_t claim;
    DiagEvent event;
};
static_assert(sizeof(DiagSlot) == 128 && offsetof(DiagSlot, event) == 8);

namespace diag_atomic {

inline bool TryPop(DiagSlot& slot, DiagEvent& event) noexcept {
    if (CompareExchange(slot.state, Reading, Ready) != Ready) {
        return false;
    }
    event = slot.event;
    Store(slot.state, Free);
    return true;
}

}  // namespace diag_atomic

template <std::size_t Capacity>
struct DiagSlots {
    std::uint32_t cursor;
    std::uint32_t drop_busy;
    DiagSlot slots[Capacity];

    bool TryPush(const DiagEvent& event) noexcept {
        const auto first = diag_atomic::FetchAdd(cursor, 1);
        for (std::uint32_t offset = 0; offset < 2; ++offset) {
            auto& slot = slots[(first + offset) % Capacity];
            if (diag_atomic::CompareExchange(slot.state, Writing, Free) == Free) {
                diag_atomic::Store(slot.claim, first);
                slot.event = event;
                diag_atomic::Store(slot.state, Ready);
                return true;
            }
        }
        diag_atomic::FetchAdd(drop_busy, 1);
        return false;
    }

    static bool TryPop(DiagSlot& slot, DiagEvent& event) noexcept {
        return diag_atomic::TryPop(slot, event);
    }

    std::uint32_t Drops() const noexcept { return diag_atomic::Load(drop_busy); }
};

struct DiagTransportPool {
    static constexpr std::size_t kNormalCapacity = 512;
    static constexpr std::size_t kPriorityCapacity = 128;
    static constexpr std::size_t kTotalCapacity = kNormalCapacity + kPriorityCapacity;

    DiagSlots<kNormalCapacity> normal;
    DiagSlots<kPriorityCapacity> priority;

    static bool TryPop(DiagSlot& slot, DiagEvent& event) noexcept {
        return diag_atomic::TryPop(slot, event);
    }

    bool TryPush(const DiagEvent& event) noexcept {
        const bool lifecycle = event.event_id == DiagEventId::SessionStart ||
                               event.event_id == DiagEventId::SessionEnd ||
                               event.event_id == DiagEventId::IpcOwnerStart ||
                               event.event_id == DiagEventId::DiagTransport ||
                               event.event_id == DiagEventId::DiagCoverage;
        return event.level <= DiagLevel::Warn || lifecycle ? priority.TryPush(event)
                                                           : normal.TryPush(event);
    }

    template <class Visitor>
    void VisitSlots(Visitor&& visit) {
        for (auto& slot : priority.slots) {
            visit(slot);
        }
        for (auto& slot : normal.slots) {
            visit(slot);
        }
    }
};
static_assert(std::is_trivially_copyable_v<DiagTransportPool>);
static_assert(sizeof(DiagTransportPool) == 81936);

class FlightRecorder {
public:
    static constexpr std::size_t kCapacity = 8192;

    void Record(const DiagEvent& event) {
        switch (event.role) {
            case DiagRole::Loader:
                loader_.Record(event);
                break;
            case DiagRole::Service:
                service_.Record(event);
                break;
            case DiagRole::Client:
                client_.Record(event);
                break;
            case DiagRole::Count:
                break;
        }
    }

    std::uint64_t Overwritten() const {
        return loader_.Overwritten() + service_.Overwritten() + client_.Overwritten();
    }

    std::vector<DiagEvent> Freeze() const {
        std::vector<DiagEvent> events;
        events.reserve(kCapacity);
        loader_.CopyTo(events);
        service_.CopyTo(events);
        client_.CopyTo(events);
        std::sort(events.begin(), events.end(), [](const DiagEvent& a, const DiagEvent& b) {
            return std::tie(a.qpc_ticks, a.pid, a.producer_seq) <
                   std::tie(b.qpc_ticks, b.pid, b.producer_seq);
        });
        return events;
    }

private:
    template <std::size_t Capacity>
    struct History {
        std::array<DiagEvent, Capacity> events{};
        std::uint64_t count = 0;

        void Record(const DiagEvent& event) { events[count++ % Capacity] = event; }
        std::uint64_t Overwritten() const { return count > Capacity ? count - Capacity : 0; }
        void CopyTo(std::vector<DiagEvent>& out) const {
            out.insert(out.end(), events.begin(),
                       events.begin() +
                           static_cast<std::size_t>(std::min<std::uint64_t>(count, Capacity)));
        }
    };

    History<4096> loader_;
    History<2048> service_;
    History<2048> client_;
};

}  // namespace doubao_table::core
