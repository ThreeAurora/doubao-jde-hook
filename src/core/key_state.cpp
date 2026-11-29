#include "core/key_state.h"

#include <utility>

namespace doubao_table::core {

RawKeyResult RawKeyState::Apply(RawBufferManager& raw, RawKeyEvent event, bool chinese,
                                bool composition_active) {
    const bool toggled_caps_lock = event.key == RawKey::CapsLock && event.down && !caps_key_down_;
    if (event.key == RawKey::CapsLock) {
        if (toggled_caps_lock) {
            caps_lock_ = !caps_lock_;
        }
        caps_key_down_ = event.down;
    }

    const bool ends_composition = event.key == RawKey::Space || event.key == RawKey::Enter ||
                                  event.key == RawKey::Digit || event.key == RawKey::Escape ||
                                  toggled_caps_lock;
    if (!chinese || (event.down && ends_composition)) {
        ResetSelection();
        const auto reason =
            !chinese
                ? RawReason::NotChinese
                : (toggled_caps_lock
                       ? RawReason::CapsLock
                       : (event.key == RawKey::Escape ? RawReason::Escape : RawReason::Commit));
        return {raw.ClearActive() ? RawKeyEffect::Changed : RawKeyEffect::None, '\0', {}, reason};
    }

    if (event.down && event.key == RawKey::Shift && raw.ActiveLength() != 0) {
        ResetSelection();
        if (composition_active) {
            auto literal = raw.ActiveKeys();
            raw.ClearActive();
            return {RawKeyEffect::FlushLiteral, '\0', std::move(literal), RawReason::LiteralFlush};
        }
        raw.ClearActive();
        return {RawKeyEffect::Changed, '\0', {}, RawReason::Shift};
    }

    if (event.down && event.key == RawKey::Letter && !event.shortcut) {
        if (event.shift || caps_lock_) {
            ResetSelection();
            return {raw.ClearActive() ? RawKeyEffect::Changed : RawKeyEffect::None,
                    '\0',
                    {},
                    RawReason::UppercaseSuppressed};
        }
        const bool pending = selection_pending_;
        if (pending) {
            ResetSelection();
            raw.ClearActive();
        }
        const char previous = raw.ActiveBack();
        if (raw.AppendLetter(event.letter)) {
            return {RawKeyEffect::Appended, previous, {}, RawReason::Letter, pending};
        }
    }

    if (event.down && event.key == RawKey::Backspace) {
        const bool changed = raw.Backspace();
        return {changed ? RawKeyEffect::Changed : RawKeyEffect::None,
                '\0',
                {},
                changed ? RawReason::Backspace : RawReason::EmptyBackspace};
    }
    if (!event.down && event.key == RawKey::Punctuation) {
        return {raw.ClearActive() ? RawKeyEffect::Changed : RawKeyEffect::None,
                '\0',
                {},
                RawReason::NonNavigationUp};
    }
    if (event.down && event.key == RawKey::Letter) {
        return {RawKeyEffect::None,
                '\0',
                {},
                event.shortcut ? RawReason::Modifier : RawReason::MaxKeys};
    }
    if (event.key == RawKey::Shift) {
        return {RawKeyEffect::None, '\0', {}, RawReason::Shift};
    }
    return {};
}

}  // namespace doubao_table::core
