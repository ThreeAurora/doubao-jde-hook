#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace doubao_table::target {

inline constexpr std::uint16_t kImageMachineAmd64 = 0x8664;
inline constexpr std::uint32_t kV11112Timestamp = 0x6b0174c1u;
inline constexpr std::uint32_t kV11112ImageSize = 0x02092000u;
// v1.1.1.13：与 v1.1.1.12 同一代码布局的重新构建（文件大小、SizeOfImage、
// 六个补丁点字节全部一致，仅 PE 时间戳不同）。
inline constexpr std::uint32_t kV11113Timestamp = 0x6b0e4a74u;
inline constexpr std::uint32_t kV11113ImageSize = 0x02092000u;
inline constexpr std::uint32_t kV10023Timestamp = 0x6ae856b7u;
inline constexpr std::uint32_t kV10023ImageSize = 0x01f8d000u;

enum class ExactDoubaoVersion {
    Unsupported,
    V1_1_1_12,
    V1_1_1_13,
    V1_0_0_23,
};

// Exact PE identity check: only verified Doubao builds are allowed to be hooked.
// Unknown builds are strictly rejected because internal struct layouts (engine,
// ranked_result, candidate fields, input_state deadlock semantics) cannot be
// proven by code signatures alone.
inline ExactDoubaoVersion MatchExactDoubaoPe(std::uint16_t machine, std::uint32_t timestamp,
                                             std::uint32_t image_size) {
    if (machine != kImageMachineAmd64) {
        return ExactDoubaoVersion::Unsupported;
    }
    if (timestamp == kV11112Timestamp && image_size == kV11112ImageSize) {
        return ExactDoubaoVersion::V1_1_1_12;
    }
    if (timestamp == kV11113Timestamp && image_size == kV11113ImageSize) {
        return ExactDoubaoVersion::V1_1_1_13;
    }
    if (timestamp == kV10023Timestamp && image_size == kV10023ImageSize) {
        return ExactDoubaoVersion::V1_0_0_23;
    }
    return ExactDoubaoVersion::Unsupported;
}

inline constexpr std::size_t kDetourPatchSize = 5;
inline constexpr std::size_t kPagingPatchSize = 8;

inline constexpr std::array<unsigned char, 4> kDetourRelayPrologue{0x55, 0x48, 0x89, 0xe5};
inline constexpr std::array<unsigned char, 4> kPagingCallPrefix{0x48, 0x8b, 0xce, 0xe8};
inline constexpr std::array<unsigned char, 9> kPagingRelayPrologue{
    0x48, 0x8b, 0xd7,                    // mov rdx, rdi
    0xff, 0x25, 0x00, 0x00, 0x00, 0x00,  // jmp qword ptr [rip+0]
};

// Cross-process snapshot of the verified hook contract published by Service Hook
// back to Loader as defense-in-depth for PID-scoped remote health checks.
struct ResolvedProfileSnapshot {
    bool verified = false;
    std::uint32_t pid = 0;
    std::int32_t strategy = 0;
    bool native_selection = false;
    std::size_t count_call_offset = 0;
    std::size_t hook_site_rva = 0;
    std::size_t candidate_count_rva = 0;
};

inline bool ValidateDetourPatch(const unsigned char* patch, std::size_t size,
                                std::uintptr_t site_address, std::uintptr_t& decoded_target_out) {
    decoded_target_out = 0;
    if (size != 5 || patch[0] != 0xe9) {
        return false;
    }
    std::int32_t displacement = 0;
    std::memcpy(&displacement, patch + 1, sizeof(displacement));
    const auto next_ip = site_address + size;
    const auto target = next_ip + static_cast<std::uintptr_t>(displacement);
    if (next_ip < site_address || target < 0x10000 ||
        (displacement < 0 ? target > next_ip : target < next_ip)) {
        return false;
    }
    decoded_target_out = target;
    return true;
}

inline bool MatchesDetourRelayPrologue(const unsigned char* relay, std::size_t size) {
    return size >= kDetourRelayPrologue.size() &&
           std::memcmp(relay, kDetourRelayPrologue.data(), kDetourRelayPrologue.size()) == 0;
}

// Pure validator for v1.0.0.23 8-byte `mov rcx, rsi; call rel32` call block.
// Returns true ONLY when the prefix matches AND the decoded call target differs
// from the unpatched original `candidate_count` address.
inline bool ValidatePagingCallBlockPatch(const unsigned char block[kPagingPatchSize],
                                         std::uintptr_t site_address, std::size_t call_offset,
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
    const std::intptr_t next_ip = static_cast<std::intptr_t>(site_address + call_offset + 5);
    const auto target = static_cast<std::uintptr_t>(next_ip + displacement);
    decoded_target_out = target;
    return target != 0 && target != original_target_address;
}

inline bool MatchesPagingRelayPrologue(const unsigned char relay[9]) {
    return std::memcmp(relay, kPagingRelayPrologue.data(), kPagingRelayPrologue.size()) == 0;
}

// Select which exact-version profile contract Loader should trust for health checks:
// 1. Prefer Service's live verified snapshot when it matches `target_pid` and has valid RVA.
// 2. Otherwise fall back to Loader's file-detected profile ONLY if it matches an exact supported
//    version (`v1.1.1.12` or `v1.0.0.23`) for `target_pid`.
// 3. Unsupported versions return false and are never health-checked or hooked.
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
