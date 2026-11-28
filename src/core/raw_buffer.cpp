#include "core/raw_buffer.h"

#include <algorithm>

namespace doubao_table::core {
namespace {

bool MatchesTarget(std::uint32_t slot_pid, std::uint64_t slot_window, std::uint32_t target_pid,
                   std::uint64_t target_window) {
    if (target_window != 0) {
        // When a non-zero HWND is specified, never match a different window
        // solely because it shares the same PID.
        if (slot_window != target_window) {
            return false;
        }
        return target_pid == 0 || slot_pid == target_pid;
    }
    return target_pid != 0 && slot_pid == target_pid;
}

bool IsStale(const RawWindowSlot& slot, const ExternalResetEvent& ev) {
    return ev.generation != 0 && !slot.keys.empty() && slot.generation != ev.generation;
}

}  // namespace

RawWindowSlot& RawBufferManager::SlotFor(std::uint32_t pid, std::uint64_t window_id,
                                         RawSlotChange* change) {
    for (auto& slot : slots_) {
        if (slot.pid == pid && slot.window_id == window_id) {
            if (change) {
                change->existing = true;
            }
            return slot;
        }
    }
    if (slots_.size() >= kMaxWindows) {
        if (change) {
            change->evicted_slots = slots_.size();
        }
        slots_.clear();
    }
    slots_.push_back(RawWindowSlot{pid, window_id, {}, 0, generation_});
    return slots_.back();
}

const RawWindowSlot* RawBufferManager::FindSlot(std::uint32_t pid, std::uint64_t window_id) const {
    for (const auto& slot : slots_) {
        if (slot.pid == pid && slot.window_id == window_id) {
            return &slot;
        }
    }
    return nullptr;
}

void RawBufferManager::ConsumePendingFor(RawWindowSlot& slot, RawSlotChange* change) {
    pending_resets_.erase(std::remove_if(pending_resets_.begin(), pending_resets_.end(),
                                         [&](const ExternalResetEvent& pending) {
                                             if (!MatchesTarget(slot.pid, slot.window_id,
                                                                pending.pid, pending.window_id)) {
                                                 return false;
                                             }
                                             if (!IsStale(slot, pending)) {
                                                 slot.keys.clear();
                                                 if (change) {
                                                     ++change->pending_applied;
                                                 }
                                             } else if (change) {
                                                 ++change->pending_stale;
                                             }
                                             return true;
                                         }),
                          pending_resets_.end());
}

bool RawBufferManager::SetForeground(std::uint64_t window_id, std::uint32_t pid,
                                     RawSlotChange* change) {
    if (window_id == active_window_ && pid == active_pid_) {
        return false;
    }
    active_window_ = window_id;
    active_pid_ = pid;
    ConsumePendingFor(SlotFor(pid, window_id, change), change);
    BumpGeneration();
    return true;
}

ResetOutcome RawBufferManager::ConsumeExternalReset(const ExternalResetEvent& ev,
                                                    RawResetChange* change) {
    if (ev.seq <= consumed_reset_seq_) {
        return ResetOutcome::IgnoredDuplicate;
    }
    consumed_reset_seq_ = ev.seq;

    // 1. Target is the currently active foreground slot.
    if (MatchesTarget(active_pid_, active_window_, ev.pid, ev.window_id)) {
        auto& slot = SlotFor(active_pid_, active_window_);
        if (change) {
            change->length_before = slot.keys.size();
        }
        if (IsStale(slot, ev)) {
            if (change) {
                change->length_after = slot.keys.size();
            }
            return ResetOutcome::IgnoredStaleGeneration;
        }
        slot.keys.clear();
        BumpGeneration();
        return ResetOutcome::ClearedActive;
    }

    // 2. Target is a background slot: clear it directly without touching active foreground!
    bool matched = false;
    bool cleared_any = false;
    for (auto& slot : slots_) {
        if (slot.pid == active_pid_ && slot.window_id == active_window_) {
            continue;
        }
        if (!MatchesTarget(slot.pid, slot.window_id, ev.pid, ev.window_id)) {
            continue;
        }
        matched = true;
        if (change) {
            change->length_before += slot.keys.size();
        }
        if (!IsStale(slot, ev)) {
            slot.keys.clear();
            cleared_any = true;
        }
        if (change) {
            change->length_after += slot.keys.size();
        }
    }
    if (cleared_any) {
        return ResetOutcome::ClearedBackground;
    }
    if (matched) {
        return ResetOutcome::IgnoredStaleGeneration;
    }

    // 3. Target slot does not exist yet: retain pending reset so it is not lost.
    const auto pending = std::find_if(pending_resets_.begin(), pending_resets_.end(),
                                      [&](const ExternalResetEvent& p) {
                                          return p.pid == ev.pid && p.window_id == ev.window_id;
                                      });
    if (pending == pending_resets_.end()) {
        if (pending_resets_.size() >= kMaxPendingResets) {
            if (change) {
                change->pending_evicted_seq = pending_resets_.front().seq;
            }
            pending_resets_.erase(pending_resets_.begin());
        }
        pending_resets_.push_back(ev);
    } else if (ev.generation >= pending->generation) {
        *pending = ev;
    }
    if (change) {
        change->pending_count = pending_resets_.size();
    }
    return ResetOutcome::RecordedPending;
}

bool RawBufferManager::AppendLetter(char lower_letter) {
    auto& slot = SlotFor(active_pid_, active_window_);
    if (slot.keys.size() >= kMaxKeys) {
        return false;
    }
    slot.keys.push_back(lower_letter);
    slot.generation = generation_;
    return true;
}

bool RawBufferManager::Backspace() {
    auto& slot = SlotFor(active_pid_, active_window_);
    if (slot.keys.empty()) {
        return false;
    }
    slot.keys.pop_back();
    if (slot.keys.empty()) {
        BumpGeneration();
    }
    return true;
}

bool RawBufferManager::ClearActive() {
    auto& slot = SlotFor(active_pid_, active_window_);
    if (slot.keys.empty()) {
        return false;
    }
    slot.keys.clear();
    BumpGeneration();
    return true;
}

void RawBufferManager::BumpGeneration() {
    SlotFor(active_pid_, active_window_).generation = ++generation_;
}

std::string RawBufferManager::ActiveKeys() const { return std::string(ActiveView()); }

std::string_view RawBufferManager::ActiveView() const {
    const auto* slot = FindSlot(active_pid_, active_window_);
    return slot ? std::string_view(slot->keys) : std::string_view();
}

std::size_t RawBufferManager::ActiveLength() const {
    const auto* slot = FindSlot(active_pid_, active_window_);
    return slot ? slot->keys.size() : 0;
}

char RawBufferManager::ActiveBack() const {
    const auto* slot = FindSlot(active_pid_, active_window_);
    return (slot && !slot->keys.empty()) ? slot->keys.back() : '\0';
}

void RawBufferManager::SetActiveSequence(std::int32_t seq) {
    SlotFor(active_pid_, active_window_).sequence = seq;
}

std::int32_t RawBufferManager::ActiveSequence() const {
    const auto* slot = FindSlot(active_pid_, active_window_);
    return slot ? slot->sequence : 0;
}

}  // namespace doubao_table::core
