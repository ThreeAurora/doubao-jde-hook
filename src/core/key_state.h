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
