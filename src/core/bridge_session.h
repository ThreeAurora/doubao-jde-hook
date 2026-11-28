#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace doubao_table::core {

// Per-pipe composition session state for the Full-Pinyin bridge.
struct BridgeSession {
    std::uint64_t generation = 0;
    std::string raw;
    std::string sent;
    bool active = false;
};

// Pure action plan produced by calibrating session state against Doubao's real
// composition string (from original RpcPipe_GetCompTextUtf8).
enum class BridgeSyncReason : std::uint8_t {
    EmptyTarget, EmptyActual, GenerationChanged, Delta, Backspace, TargetChanged, Drift
};

struct BridgeSyncDecision {
    // True ONLY when actual Doubao composition is non-empty and must be
    // cancelled via VK_ESCAPE before replaying `letters_to_send`.
    // Guaranteed FALSE whenever actual composition is empty (never blind-backspace).
    bool cancel_existing = false;
    std::string letters_to_send;
    bool needs_raw_display = false;
    BridgeSyncReason reason = BridgeSyncReason::EmptyTarget;
};

// Strip display-only separators (' and whitespace) and lowercase ASCII A-Z.
std::string NormalizeCompositionText(std::string_view comp);

// Decide the safest minimal RPC action to move Doubao's real composition to
// `target_letters`, preserving monotonic append fast paths and recovering
// cleanly via Esc + full replay on drift, backspace, or generation change.
BridgeSyncDecision PlanBridgeSync(const BridgeSession& session,
                                  std::uint64_t generation,
                                  std::string_view actual_comp_raw,
                                  std::string_view target_letters,
                                  bool is_backspace);

void CommitBridgeSync(BridgeSession& session, std::uint64_t generation,
                      std::string_view raw, std::string_view target_letters);

void ResetBridgeSession(BridgeSession& session);

}  // namespace doubao_table::core
