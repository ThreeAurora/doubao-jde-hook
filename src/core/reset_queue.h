#pragma once

#include "core/raw_buffer.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <type_traits>
#include <vector>

namespace doubao_table::core {

struct ResetQueueEntry {
    std::int32_t seq;
    std::uint32_t pid;
    std::uint64_t hwnd;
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

inline void ResetQueueInit(ResetQueueData& q) {
    q.next_seq = 0;
    q.count = 0;
    q.head = 0;
    for (auto& e : q.entries) {
        e = ResetQueueEntry{0, 0, 0};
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

// Push a reset event under external mutex protection.
// Coalesces duplicate entries targeting the same (pid, hwnd) by refreshing seq
// so a noisy target cannot evict other windows' resets. When all kCapacity
// distinct slots are full, explicitly evicts the oldest entry.
inline std::int32_t ResetQueuePush(ResetQueueData& q, std::uint32_t pid, std::uint64_t hwnd) {
    if (q.head >= ResetQueueData::kCapacity || q.count > ResetQueueData::kCapacity) {
        ResetQueueSanitizeAfterAbandon(q);
    }
    const std::int32_t seq = ++q.next_seq;

    // Coalesce if an entry for the exact same (pid, hwnd) is already queued.
    for (std::uint32_t i = 0; i < q.count; ++i) {
        const std::uint32_t idx = (q.head + i) % ResetQueueData::kCapacity;
        if (q.entries[idx].pid == pid && q.entries[idx].hwnd == hwnd) {
            q.entries[idx].seq = seq;
            return seq;
        }
    }

    if (q.count == ResetQueueData::kCapacity) {
        // Explicit FIFO overflow policy: evict the oldest entry.
        q.head = (q.head + 1) % ResetQueueData::kCapacity;
        --q.count;
    }
    const std::uint32_t tail = (q.head + q.count) % ResetQueueData::kCapacity;
    q.entries[tail] = ResetQueueEntry{seq, pid, hwnd};
    ++q.count;
    return seq;
}

// Drain all queued events with seq > cursor_seq under external mutex protection.
// Copies events to a local vector and empties the queue so the mutex can be
// released immediately before any RawBuffer / PublishRaw / logging work.
inline std::vector<ExternalResetEvent> ResetQueueDrain(ResetQueueData& q,
                                                       std::int32_t& cursor_seq) {
    if (q.head >= ResetQueueData::kCapacity || q.count > ResetQueueData::kCapacity) {
        ResetQueueSanitizeAfterAbandon(q);
    }
    std::vector<ExternalResetEvent> out;
    if (q.count == 0) {
        return out;
    }
    out.reserve(q.count);
    for (std::uint32_t i = 0; i < q.count; ++i) {
        const auto& e = q.entries[(q.head + i) % ResetQueueData::kCapacity];
        if (e.seq > cursor_seq) {
            out.push_back(ExternalResetEvent{e.seq, e.pid, e.hwnd});
        }
    }
    // Coalesced entries may have a refreshed seq out of slot order; sort by seq
    // so downstream consumers always see strictly monotonic sequence numbers.
    std::sort(out.begin(), out.end(),
              [](const ExternalResetEvent& a, const ExternalResetEvent& b) {
                  return a.seq < b.seq;
              });
    if (!out.empty()) {
        cursor_seq = out.back().seq;
    }
    q.head = 0;
    q.count = 0;
    return out;
}

}  // namespace doubao_table::core
