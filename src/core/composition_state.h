#pragma once

#include <cstdint>

namespace doubao_table::core {

enum class CompositionProbeState {
    Active,
    Inactive,
    Unknown
};

constexpr CompositionProbeState MergeCompositionProbes(CompositionProbeState tsf,
                                                       CompositionProbeState imm) {
    if (tsf == CompositionProbeState::Active || imm == CompositionProbeState::Active) {
        return CompositionProbeState::Active;
    }
    if (tsf == CompositionProbeState::Inactive || imm == CompositionProbeState::Inactive) {
        return CompositionProbeState::Inactive;
    }
    return CompositionProbeState::Unknown;
}

struct CompositionContext {
    std::uint32_t pid = 0;
    std::uint32_t tid = 0;
    std::uint64_t window_id = 0;
    std::uint64_t generation = 0;
    bool has_raw = false;
};

// Each GUI thread owns its tracker. Empty raw has no reset target and may
// already represent a commit while the host is still processing that key.
class CompositionTracker {
public:
    CompositionContext Observe(CompositionProbeState state, const CompositionContext& context) {
        if (state == CompositionProbeState::Active && context.has_raw) {
            owner_ = context;
        } else if (state == CompositionProbeState::Inactive) {
            const auto ended = owner_;
            owner_ = {};
            return ended;
        }
        return {};
    }

private:
    CompositionContext owner_;
};

}  // namespace doubao_table::core
