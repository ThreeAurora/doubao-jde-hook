#pragma once

#include "core/raw_buffer.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace doubao_table::core {

// Lock-free MPSC (multi-producer, single-consumer) ring buffer for external
// composition-end reset events.
// Shared between host unit tests (std::atomic) and IPC v6 shared memory layout.
struct ResetRingSlot {
    std::atomic<std::int32_t> ready_seq;
    std::atomic<std::uint32_t> pid;
    std::atomic<std::uint64_t> hwnd;
};

struct ResetRingBuffer {
    static constexpr std::size_t kCapacity = 32;  // Must be power of two
    static_assert((kCapacity & (kCapacity - 1)) == 0);
    static_assert(std::atomic<std::int32_t>::is_always_lock_free);
    static_assert(std::atomic<std::uint32_t>::is_always_lock_free);
    static_assert(std::atomic<std::uint64_t>::is_always_lock_free);

    std::atomic<std::int32_t> next_seq;
    ResetRingSlot slots[kCapacity];

    void Reset() {
        next_seq.store(0, std::memory_order_relaxed);
        for (auto& slot : slots) {
            slot.ready_seq.store(0, std::memory_order_relaxed);
            slot.pid.store(0, std::memory_order_relaxed);
            slot.hwnd.store(0, std::memory_order_relaxed);
        }
    }

    // Reserve an exclusive ticket seq without yet publishing ready_seq.
    // Exposed for unit testing out-of-order multi-producer commits.
    std::int32_t ReserveTicket() {
        return next_seq.fetch_add(1, std::memory_order_acq_rel) + 1;
    }

    void CommitTicket(std::int32_t seq, std::uint32_t pid, std::uint64_t hwnd) {
        auto& slot = slots[static_cast<std::size_t>(seq) & (kCapacity - 1)];
        slot.pid.store(pid, std::memory_order_relaxed);
        slot.hwnd.store(hwnd, std::memory_order_relaxed);
        slot.ready_seq.store(seq, std::memory_order_release);
    }

    std::int32_t Push(std::uint32_t pid, std::uint64_t hwnd) {
        const std::int32_t seq = ReserveTicket();
        CommitTicket(seq, pid, hwnd);
        return seq;
    }

    // Single-consumer drain: reads all newly committed events after `cursor_seq`
    // in sequence order, advancing `cursor_seq`. Never drops consecutive events
    // from multiple concurrent producers within kCapacity.
    std::vector<ExternalResetEvent> Drain(std::int32_t& cursor_seq) const {
        std::vector<ExternalResetEvent> out;
        const std::int32_t latest = next_seq.load(std::memory_order_acquire);
        if (latest <= cursor_seq) {
            return out;
        }
        if (latest - cursor_seq > static_cast<std::int32_t>(kCapacity)) {
            cursor_seq = latest - static_cast<std::int32_t>(kCapacity);
        }

        for (std::int32_t seq = cursor_seq + 1; seq <= latest; ++seq) {
            const auto& slot = slots[static_cast<std::size_t>(seq) & (kCapacity - 1)];
            std::int32_t ready = slot.ready_seq.load(std::memory_order_acquire);
            for (int spin = 0; ready < seq && spin < 64; ++spin) {
                ready = slot.ready_seq.load(std::memory_order_acquire);
            }
            if (ready < seq) {
                // Producer still in flight; stop here so we preserve ordering and
                // retry on the next drain (unless deeply overwritten / abandoned).
                if (latest - seq >= static_cast<std::int32_t>(kCapacity / 2)) {
                    cursor_seq = seq;
                    continue;
                }
                break;
            }
            if (ready > seq) {
                // Slot was already wrapped and overwritten by a newer ticket.
                cursor_seq = seq;
                continue;
            }

            const std::uint32_t pid = slot.pid.load(std::memory_order_relaxed);
            const std::uint64_t hwnd = slot.hwnd.load(std::memory_order_relaxed);
            // Re-validate ready_seq after reading payload to guard against wraparound.
            if (slot.ready_seq.load(std::memory_order_acquire) != seq) {
                cursor_seq = seq;
                continue;
            }
            out.push_back(ExternalResetEvent{seq, pid, hwnd});
            cursor_seq = seq;
        }
        return out;
    }
};

}  // namespace doubao_table::core
