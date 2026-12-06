#pragma once

#include "core/raw_buffer.h"
#include "core/diag_event.h"

namespace doubao_table::core {

enum class RawKey {
    Letter,
    Shift,
    CapsLock,
    Space,
    Enter,
    Digit,
    Backspace,
    Escape,
    Punctuation,
    Other,
    Count,
};

struct RawKeyEvent {
    RawKey key;
    bool down;
    char letter = '\0';
    bool shift = false;
    bool shortcut = false;
};

enum class RawKeyEffect {
    None,
    Changed,
    Appended,
    FlushLiteral
};

struct RawKeyResult {
    RawKeyEffect effect = RawKeyEffect::None;
    char previous_letter = '\0';
    std::string literal;
    RawReason reason = RawReason::None;
    bool cleared_pending = false;
};

class RawKeyState {
public:
    explicit RawKeyState(bool caps_lock = false) : caps_lock_(caps_lock) {}

    RawKeyResult Apply(RawBufferManager& raw, RawKeyEvent event, bool chinese,
                       bool composition_active);
    // CapsLock 不能只靠自身记账：场景闸门（全屏游戏）会整段丢弃按键，
    // 内部的按下/抬起会与系统真实大写状态永久错位，导致之后每个字母都被
    // 当成大写压制、再也不产生组码。以系统状态为准覆盖，返回是否发生了纠正。
    bool SyncCapsLock(bool caps_lock) {
        if (caps_lock_ == caps_lock) {
            return false;
        }
        caps_lock_ = caps_lock;
        caps_key_down_ = false;
        return true;
    }
    bool CapsLockOn() const { return caps_lock_; }
    void SelectionPending() { selection_pending_ = true; }
    void ResetSelection() { selection_pending_ = false; }
    unsigned StateBits() const {
        return (caps_lock_ ? KeyStateBits::kCapsLock : 0u) |
               (caps_key_down_ ? KeyStateBits::kCapsKeyDown : 0u) |
               (selection_pending_ ? KeyStateBits::kSelectionPending : 0u);
    }

private:
    bool caps_lock_ = false;
    bool caps_key_down_ = false;
    bool selection_pending_ = false;
};

}  // namespace doubao_table::core
