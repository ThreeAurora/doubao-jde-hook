#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace doubao_table::target {

inline constexpr std::uint16_t kImageMachineAmd64 = 0x8664;
inline constexpr std::uint32_t kV11112Timestamp = 0x6b0174c1u;
inline constexpr std::uint32_t kV11112ImageSize = 0x02092000u;
inline constexpr std::uint32_t kV10023Timestamp = 0x6ae856b7u;
inline constexpr std::uint32_t kV10023ImageSize = 0x01f8d000u;

enum class ExactDoubaoVersion {
    Unsupported,
    V1_1_1_12,
    V1_0_0_23,
};

// Exact PE identity check: only verified Doubao builds are allowed to be hooked.
// Unknown builds are strictly rejected because internal struct layouts (engine,
// ranked_result, candidate fields, input_state deadlock semantics) cannot be
// proven by code signatures alone.
inline ExactDoubaoVersion MatchExactDoubaoPe(std::uint16_t machine,
                                             std::uint32_t timestamp,
                                             std::uint32_t image_size) {
    if (machine != kImageMachineAmd64) {
        return ExactDoubaoVersion::Unsupported;
    }
    if (timestamp == kV11112Timestamp && image_size == kV11112ImageSize) {
        return ExactDoubaoVersion::V1_1_1_12;
    }
    if (timestamp == kV10023Timestamp && image_size == kV10023ImageSize) {
        return ExactDoubaoVersion::V1_0_0_23;
    }
    return ExactDoubaoVersion::Unsupported;
}

inline constexpr std::array<unsigned char, 4> kPagingCallPrefix{0x48, 0x8b, 0xce, 0xe8};
inline constexpr std::array<unsigned char, 9> kPagingRelayPrologue{
    0x48, 0x8b, 0xd7,                    // mov rdx, rdi
    0xff, 0x25, 0x00, 0x00, 0x00, 0x00,  // jmp qword ptr [rip+0]
};

// Cross-process snapshot of the verified hook interface contract published by
// Service Hook back to Loader so dynamic interface-verified builds use the
// exact resolved RVAs during remote health checks.
struct ResolvedProfileSnapshot {
    bool verified = false;
    std::uint32_t pid = 0;
    std::int32_t strategy = 0;
    bool native_selection = false;
    std::size_t count_call_offset = 0;
    std::size_t hook_site_rva = 0;
    std::size_t candidate_count_rva = 0;
};

// Pure validator for v1.0.0.23 / dynamic 8-byte `mov rcx, rsi; call rel32` call block.
// Returns true ONLY when the prefix matches AND the decoded call target differs
// from the unpatched original `candidate_count` address.
inline bool ValidatePagingCallBlockPatch(const unsigned char block[8],
                                         std::uintptr_t site_address,
                                         std::size_t call_offset,
                                         std::uintptr_t original_target_address,
                                         std::uintptr_t& decoded_target_out) {
    decoded_target_out = 0;
    if (call_offset != 3) {
        return false;
    }
    if (std::memcmp(block, kPagingCallPrefix.data(), kPagingCallPrefix.size()) != 0) {
        return false;
    }
    std::int32_t displacement = 0;
    std::memcpy(&displacement, block + call_offset + 1, sizeof(displacement));
    const std::intptr_t next_ip =
        static_cast<std::intptr_t>(site_address + call_offset + 5);
    const auto target = static_cast<std::uintptr_t>(next_ip + displacement);
    decoded_target_out = target;
    return target != 0 && target != original_target_address;
}

inline bool MatchesPagingRelayPrologue(const unsigned char relay[9]) {
    return std::memcmp(relay, kPagingRelayPrologue.data(), kPagingRelayPrologue.size()) == 0;
}

// Select which profile contract Loader should trust for remote health checking:
// 1. Prefer Service's live verified snapshot when it matches `target_pid` and has valid RVA.
// 2. Otherwise fall back to Loader's file-detected profile ONLY if it is an exact known version.
// 3. Unknown builds without a live verified snapshot return false (never check guessed RVAs).
inline bool SelectHealthCheckContract(std::uint32_t target_pid,
                                      const ResolvedProfileSnapshot& service_snapshot,
                                      bool file_profile_known_exact,
                                      const ResolvedProfileSnapshot& file_snapshot,
                                      ResolvedProfileSnapshot& selected_out) {
    if (service_snapshot.verified && service_snapshot.pid == target_pid &&
        service_snapshot.hook_site_rva != 0) {
        selected_out = service_snapshot;
        return true;
    }
    if (file_profile_known_exact && file_snapshot.hook_site_rva != 0) {
        selected_out = file_snapshot;
        return true;
    }
    selected_out = ResolvedProfileSnapshot{};
    return false;
}

}  // namespace doubao_table::target
