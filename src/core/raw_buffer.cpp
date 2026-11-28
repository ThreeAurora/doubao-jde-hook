#include "core/raw_buffer.h"

#include <algorithm>

namespace doubao_table::core {
namespace {

bool MatchesTarget(std::uint32_t slot_pid, std::uint64_t slot_window,
                   std::uint32_t target_pid, std::uint64_t target_window) {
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

}  // namespace

RawWindowSlot& RawBufferManager::SlotFor(std::uint32_t pid, std::uint64_t window_id) {
    for (auto& slot : slots_) {
        if (slot.pid == pid && slot.window_id == window_id) {
            return slot;
        }
    }
    if (slots_.size() >= kMaxWindows) {
        slots_.clear();
    }
    slots_.push_back(RawWindowSlot{pid, window_id, {}, 0});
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

bool RawBufferManager::ConsumePendingFor(std::uint32_t pid, std::uint64_t window_id) {
    bool matched = false;
    pending_resets_.erase(
        std::remove_if(pending_resets_.begin(), pending_resets_.end(),
                       [&](const PendingReset& pending) {
                           if (MatchesTarget(pid, window_id, pending.pid, pending.window_id)) {
                               matched = true;
                               return true;
                           }
                           return false;
                       }),
        pending_resets_.end());
    return matched;
}

bool RawBufferManager::SetForeground(std::uint64_t window_id, std::uint32_t pid) {
    if (window_id == active_window_ && pid == active_pid_) {
        return false;
    }
    active_window_ = window_id;
    active_pid_ = pid;
    auto& slot = SlotFor(pid, window_id);
    if (ConsumePendingFor(pid, window_id)) {
        slot.keys.clear();
    }
    ++generation_;
    return true;
}

ResetOutcome RawBufferManager::ConsumeExternalReset(const ExternalResetEvent& ev) {
    if (ev.seq <= consumed_reset_seq_) {
        return ResetOutcome::IgnoredDuplicate;
    }
    consumed_reset_seq_ = ev.seq;

    // 1. Target is the currently active foreground slot.
    if (MatchesTarget(active_pid_, active_window_, ev.pid, ev.window_id)) {
        auto& slot = SlotFor(active_pid_, active_window_);
        slot.keys.clear();
        ++generation_;
        return ResetOutcome::ClearedActive;
    }

    // 2. Target is a background slot: clear it directly without touching active foreground!
    bool cleared_any = false;
    for (auto& slot : slots_) {
        if (slot.pid == active_pid_ && slot.window_id == active_window_) {
            continue;
        }
        if (MatchesTarget(slot.pid, slot.window_id, ev.pid, ev.window_id)) {
            slot.keys.clear();
            cleared_any = true;
        }
    }
    if (cleared_any) {
        return ResetOutcome::ClearedBackground;
    }

    // 3. Target slot does not exist yet: retain pending reset so it is not lost.
    const bool already_pending = std::any_of(
        pending_resets_.begin(), pending_resets_.end(), [&](const PendingReset& p) {
            return p.pid == ev.pid && p.window_id == ev.window_id;
        });
    if (!already_pending) {
        if (pending_resets_.size() >= kMaxPendingResets) {
            pending_resets_.erase(pending_resets_.begin());
        }
        pending_resets_.push_back(PendingReset{ev.pid, ev.window_id});
    }
    return ResetOutcome::RecordedPending;
}

bool RawBufferManager::AppendLetter(char lower_letter) {
    auto& slot = SlotFor(active_pid_, active_window_);
    if (slot.keys.size() >= kMaxKeys) {
        return false;
    }
    slot.keys.push_back(lower_letter);
    return true;
}

bool RawBufferManager::Backspace() {
    auto& slot = SlotFor(active_pid_, active_window_);
    if (slot.keys.empty()) {
        return false;
    }
    slot.keys.pop_back();
    if (slot.keys.empty()) {
        ++generation_;
    }
    return true;
}

bool RawBufferManager::ClearActive() {
    auto& slot = SlotFor(active_pid_, active_window_);
    const bool had_keys = !slot.keys.empty();
    slot.keys.clear();
    ++generation_;
    return had_keys;
}

std::string RawBufferManager::ActiveKeys() const {
    const auto* slot = FindSlot(active_pid_, active_window_);
    return slot ? slot->keys : std::string();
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
