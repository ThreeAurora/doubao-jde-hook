#include "core/raw_buffer.h"

namespace doubao_table::core {

RawWindowSlot& RawBufferManager::SlotFor(std::uint64_t window_id) {
    for (auto& slot : slots_) {
        if (slot.window_id == window_id) {
            return slot;
        }
    }
    if (slots_.size() >= kMaxWindows) {
        slots_.clear();
    }
    slots_.push_back(RawWindowSlot{window_id, {}, 0});
    return slots_.back();
}

const RawWindowSlot* RawBufferManager::FindSlot(std::uint64_t window_id) const {
    for (const auto& slot : slots_) {
        if (slot.window_id == window_id) {
            return &slot;
        }
    }
    return nullptr;
}

bool RawBufferManager::SetForeground(std::uint64_t window_id, std::uint32_t pid) {
    if (window_id == active_window_ && pid == active_pid_) {
        return false;
    }
    active_window_ = window_id;
    active_pid_ = pid;
    SlotFor(window_id);
    ++generation_;
    return true;
}

bool RawBufferManager::ConsumeExternalReset(const ExternalResetEvent& ev) {
    if (ev.seq <= consumed_reset_seq_) {
        return false;
    }
    consumed_reset_seq_ = ev.seq;

    const bool matches_window = (ev.window_id != 0 && ev.window_id == active_window_);
    const bool matches_pid = (ev.pid != 0 && ev.pid == active_pid_);
    if (!matches_window && !matches_pid) {
        // Ignore stale or background-process composition-end notifications.
        return false;
    }

    auto& slot = SlotFor(active_window_);
    const bool had_keys = !slot.keys.empty();
    slot.keys.clear();
    ++generation_;
    return had_keys;
}

bool RawBufferManager::AppendLetter(char lower_letter) {
    auto& slot = SlotFor(active_window_);
    if (slot.keys.size() >= kMaxKeys) {
        return false;
    }
    slot.keys.push_back(lower_letter);
    return true;
}

bool RawBufferManager::Backspace() {
    auto& slot = SlotFor(active_window_);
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
    auto& slot = SlotFor(active_window_);
    const bool had_keys = !slot.keys.empty();
    slot.keys.clear();
    ++generation_;
    return had_keys;
}

std::string RawBufferManager::ActiveKeys() const {
    const auto* slot = FindSlot(active_window_);
    return slot ? slot->keys : std::string();
}

std::size_t RawBufferManager::ActiveLength() const {
    const auto* slot = FindSlot(active_window_);
    return slot ? slot->keys.size() : 0;
}

char RawBufferManager::ActiveBack() const {
    const auto* slot = FindSlot(active_window_);
    return (slot && !slot->keys.empty()) ? slot->keys.back() : '\0';
}

void RawBufferManager::SetActiveSequence(std::int32_t seq) {
    SlotFor(active_window_).sequence = seq;
}

std::int32_t RawBufferManager::ActiveSequence() const {
    const auto* slot = FindSlot(active_window_);
    return slot ? slot->sequence : 0;
}

}  // namespace doubao_table::core
