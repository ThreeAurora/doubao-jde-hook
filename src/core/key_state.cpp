#include "core/key_state.h"

#include <utility>

namespace doubao_table::core {

RawKeyResult RawKeyState::Apply(RawBufferManager& raw, RawKeyEvent event, bool chinese,
                                bool composition_active) {
    (void)composition_active;  // 仅 FlushLiteral 时代需要，Shift 改为不注入后保留参数兼容调用方
    const bool toggled_caps_lock = event.key == RawKey::CapsLock && event.down && !caps_key_down_;
    if (event.key == RawKey::CapsLock) {
        if (toggled_caps_lock) {
            caps_lock_ = !caps_lock_;
        }
        caps_key_down_ = event.down;
    }

    // CapsLock 不再作为"结束组码"清 raw：大写切换交给豆包自己处理，
    // 避免用户看到"掉挂接"。大写字母到来时仍会被 UppercaseSuppressed 清掉。
    const bool ends_composition = event.key == RawKey::Space || event.key == RawKey::Enter ||
                                  event.key == RawKey::Digit || event.key == RawKey::Escape;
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

    // Shift 只重置选择，不注入 Esc（FlushLiteral 会先清豆包组码，用户看到"先掉挂接再切英文"）。
    // 组码清理由豆包自身在 Shift 切英文时完成；这里保留 raw，交给后续 !chinese 分支。
    if (event.down && event.key == RawKey::Shift) {
        ResetSelection();
        return {RawKeyEffect::None, '\0', {}, RawReason::Shift};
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
