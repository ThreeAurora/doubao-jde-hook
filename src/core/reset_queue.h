#pragma once

#include "core/raw_buffer.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <type_traits>
#include <vector>

namespace doubao_table::core {

struct ResetQueueEntry {
    std::int32_t seq;
    std::uint32_t pid;
    std::uint64_t hwnd;
    std::uint64_t generation;
};

// Pure POD fixed-capacity queue safe for Win32 shared memory.
// Synchronized externally (Win32 named mutex in IPC; std::mutex in host tests)
// so there are no uncommitted tickets, no wraparound payload tearing, and no
// cross-cycle stale-producer overwrites.
struct ResetQueueData {
    static constexpr std::size_t kCapacity = 64;

    std::int32_t next_seq;
    std::uint32_t count;
    std::uint32_t head;
    ResetQueueEntry entries[kCapacity];
};

static_assert(std::is_trivially_copyable_v<ResetQueueEntry>);
static_assert(std::is_trivially_copyable_v<ResetQueueData>);
static_assert(sizeof(ResetQueueEntry) == 24 && offsetof(ResetQueueEntry, generation) == 16);

inline void ResetQueueInit(ResetQueueData& q) {
    q.next_seq = 0;
    q.count = 0;
    q.head = 0;
    for (auto& e : q.entries) {
        e = ResetQueueEntry{};
    }
}

// Defensive recovery invoked if the Win32 named mutex returns WAIT_ABANDONED
// (e.g. a Client process crashed while holding the lock).
inline void ResetQueueSanitizeAfterAbandon(ResetQueueData& q) {
    if (q.next_seq < 0) {
        q.next_seq = 0;
    }
    if (q.head >= ResetQueueData::kCapacity) {
        q.head = 0;
        q.count = 0;
        return;
    }
    if (q.count > ResetQueueData::kCapacity) {
        q.count = static_cast<std::uint32_t>(ResetQueueData::kCapacity);
    }

    ResetQueueEntry compacted[ResetQueueData::kCapacity]{};
    std::uint32_t valid_count = 0;
    std::int32_t max_seq = q.next_seq;
    for (std::uint32_t i = 0; i < q.count; ++i) {
        const auto& e = q.entries[(q.head + i) % ResetQueueData::kCapacity];
        if (e.seq > 0 && (e.pid != 0 || e.hwnd != 0)) {
            compacted[valid_count++] = e;
            if (e.seq > max_seq) {
                max_seq = e.seq;
            }
        }
    }
    q.head = 0;
    q.count = valid_count;
    q.next_seq = max_seq;
    for (std::uint32_t i = 0; i < valid_count; ++i) {
        q.entries[i] = compacted[i];
    }
}

enum class ResetPushOutcome : std::uint8_t {
    Failed,
    New,
    Coalesced,
    Evicted,
    Stale,
    Count,
};
struct ResetPushResult {
    std::int32_t seq = 0;
    std::uint32_t depth = 0;
    std::int32_t evicted_seq = 0;
    ResetPushOutcome outcome = ResetPushOutcome::Failed;
};

// Push a reset event under external mutex protection.
// Coalesces each (pid, hwnd) to its latest generation. When all kCapacity
// distinct slots are full, explicitly evicts the oldest entry.
inline std::int32_t ResetQueuePush(ResetQueueData& q, std::uint32_t pid, std::uint64_t hwnd,
                                   std::uint64_t generation = 0,
                                   ResetPushResult* result = nullptr) {
    if (q.head >= ResetQueueData::kCapacity || q.count > ResetQueueData::kCapacity) {
        ResetQueueSanitizeAfterAbandon(q);
    }
    const std::int32_t seq = ++q.next_seq;

    // Coalesce if an entry for the exact same (pid, hwnd) is already queued.
    for (std::uint32_t i = 0; i < q.count; ++i) {
        const std::uint32_t idx = (q.head + i) % ResetQueueData::kCapacity;
        auto& entry = q.entries[idx];
        if (entry.pid == pid && entry.hwnd == hwnd) {
            if (generation >= entry.generation) {
                entry.generation = generation;
                entry.seq = seq;
                if (result) {
                    *result = {seq, q.count, 0, ResetPushOutcome::Coalesced};
                }
            } else if (result) {
                *result = {0, q.count, 0, ResetPushOutcome::Stale};
            }
            return seq;
        }
    }

    std::int32_t evicted_seq = 0;
    if (q.count == ResetQueueData::kCapacity) {
        // Explicit FIFO overflow policy: evict the oldest entry.
        evicted_seq = q.entries[q.head].seq;
        q.head = (q.head + 1) % ResetQueueData::kCapacity;
        --q.count;
    }
    const std::uint32_t tail = (q.head + q.count) % ResetQueueData::kCapacity;
    q.entries[tail] = ResetQueueEntry{seq, pid, hwnd, generation};
    ++q.count;
    if (result) {
        *result = {seq, q.count, evicted_seq,
                   evicted_seq ? ResetPushOutcome::Evicted : ResetPushOutcome::New};
    }
    return seq;
}

struct FixedResetBatch {
    std::array<ExternalResetEvent, ResetQueueData::kCapacity> events{};
    std::size_t count = 0;

    const ExternalResetEvent* begin() const { return events.data(); }
    const ExternalResetEvent* end() const { return events.data() + count; }
};

// Drain under external mutex protection. RawBuffer work runs after unlocking.
inline FixedResetBatch ResetQueueDrainFixed(ResetQueueData& q, std::int32_t& cursor_seq) {
    if (q.head >= ResetQueueData::kCapacity || q.count > ResetQueueData::kCapacity) {
        ResetQueueSanitizeAfterAbandon(q);
    }
    FixedResetBatch out;
    if (q.count == 0) {
        return out;
    }
    for (std::uint32_t i = 0; i < q.count; ++i) {
        const auto& e = q.entries[(q.head + i) % ResetQueueData::kCapacity];
        if (e.seq > cursor_seq) {
            out.events[out.count++] = {e.seq, e.pid, e.hwnd, e.generation};
        }
    }
    // Coalesced entries may have a refreshed seq out of slot order; sort by seq
    // so downstream consumers always see strictly monotonic sequence numbers.
    std::sort(
        out.events.begin(), out.events.begin() + out.count,
        [](const ExternalResetEvent& a, const ExternalResetEvent& b) { return a.seq < b.seq; });
    if (out.count) {
        cursor_seq = out.events[out.count - 1].seq;
    }
    q.head = 0;
    q.count = 0;
    return out;
}

inline std::vector<ExternalResetEvent> ResetQueueDrain(ResetQueueData& q,
                                                       std::int32_t& cursor_seq) {
    const auto batch = ResetQueueDrainFixed(q, cursor_seq);
    return {batch.begin(), batch.end()};
}

}  // namespace doubao_table::core
