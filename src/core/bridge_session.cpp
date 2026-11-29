#include "core/bridge_session.h"

namespace doubao_table::core {

std::string NormalizeCompositionText(std::string_view comp) {
    std::string out;
    out.reserve(comp.size());
    for (char c : comp) {
        if (c == '\'' || c == ' ' || c == '\t') {
            continue;
        }
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
        out.push_back(c);
    }
    return out;
}

BridgeSyncDecision PlanBridgeSync(const BridgeSession& session,
                                  std::uint64_t generation,
                                  std::string_view actual_comp_raw,
                                  std::string_view target_letters,
                                  bool is_backspace) {
    BridgeSyncDecision decision;
    const std::string actual = NormalizeCompositionText(actual_comp_raw);

    if (target_letters.empty()) {
        decision.cancel_existing = !actual.empty();
        decision.needs_raw_display = false;
        return decision;
    }

    // Rule 1: When Doubao's real composition is empty, never send Esc/Backspace;
    // replay the full target from scratch.
    if (actual.empty()) {
        decision.reason = BridgeSyncReason::EmptyActual;
        decision.cancel_existing = false;
        decision.letters_to_send.assign(target_letters.data(), target_letters.size());
        decision.needs_raw_display = true;
        return decision;
    }

    // Rule 2: New generation (focus switch, commit, cancel, mode toggle) with a
    // non-empty leftover composition -> cancel real composition and replay cleanly.
    if (!session.active || session.generation != generation) {
        decision.reason = BridgeSyncReason::GenerationChanged;
        decision.cancel_existing = true;
        decision.letters_to_send.assign(target_letters.data(), target_letters.size());
        decision.needs_raw_display = true;
        return decision;
    }

    // Rule 3: Real composition matches cached `sent`:
    //   - monotonic prefix extension (non-backspace) -> append suffix only (zero flicker)
    //   - backspace or mode divergence (e.g. double-pinyin -> initials) -> Esc + replay
    if (actual == session.sent) {
        if (!is_backspace && target_letters.size() >= session.sent.size() &&
            target_letters.substr(0, session.sent.size()) == session.sent) {
            decision.reason = BridgeSyncReason::Delta;
            decision.cancel_existing = false;
            decision.letters_to_send.assign(target_letters.substr(session.sent.size()));
            decision.needs_raw_display = true;
            return decision;
        }
        decision.reason = is_backspace ? BridgeSyncReason::Backspace : BridgeSyncReason::TargetChanged;
        decision.cancel_existing = true;
        decision.letters_to_send.assign(target_letters.data(), target_letters.size());
        decision.needs_raw_display = true;
        return decision;
    }

    // Rule 4: Drift (actual != session.sent) -> never guess old length with N backspaces;
    // cancel real composition via Esc and replay target cleanly.
    decision.reason = BridgeSyncReason::Drift;
    decision.cancel_existing = true;
    decision.letters_to_send.assign(target_letters.data(), target_letters.size());
    decision.needs_raw_display = true;
    return decision;
}

void CommitBridgeSync(BridgeSession& session, std::uint64_t generation,
                      std::string_view raw, std::string_view target_letters) {
    if (target_letters.empty()) {
        ResetBridgeSession(session);
        return;
    }
    session.generation = generation;
    session.raw.assign(raw.data(), raw.size());
    session.sent.assign(target_letters.data(), target_letters.size());
    session.active = true;
}

void ResetBridgeSession(BridgeSession& session) {
    session.generation = 0;
    session.raw.clear();
    session.sent.clear();
    session.active = false;
}

}  // namespace doubao_table::core
