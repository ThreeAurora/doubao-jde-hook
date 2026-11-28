#include "target/doubao_profile.h"

#ifdef _WIN64

#include "common/win_util.h"
#include "target/patch_verify.h"

#include <cstring>

namespace doubao_table::target {
namespace {

constexpr std::array<unsigned char, 4> kPageBlockPrefix{0x48, 0x8b, 0xce, 0xe8};
constexpr std::array<unsigned char, 3> kPageBlockSuffix{0x44, 0x3b, 0xf0};
constexpr std::size_t kPageBlockSuffixOffset = 8;

const unsigned char kInputStateBytes[] = {
    0x48, 0x83, 0xec, 0x28, 0x65, 0x48, 0x8b, 0x04, 0x25, 0x58, 0x00, 0x00, 0x00,
};
const unsigned char kAssignWideBytes[] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x6c, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18,
    0x57, 0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b, 0x71, 0x18,
};
const unsigned char kBuildSyllablesBytes[] = {
    0x48, 0x89, 0x4c, 0x24, 0x08, 0x41, 0x56, 0x48, 0x83, 0xec, 0x30,
    0x48, 0xc7, 0x44, 0x24, 0x20, 0xfe, 0xff, 0xff, 0xff,
};
const unsigned char kMakePhraseBytes[] = {
    0x40, 0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x56, 0x41, 0x57,
    0x48, 0x83, 0xec, 0x50, 0x48, 0xc7, 0x44, 0x24, 0x30, 0xfe, 0xff, 0xff, 0xff,
};
const unsigned char kInsertCandidateBytes[] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x4c, 0x89, 0x44, 0x24, 0x18, 0x57,
    0x48, 0x83, 0xec, 0x20, 0x48, 0x8b, 0x41, 0x08,
};

DoubaoProfile ProfileV11112() {
    DoubaoProfile p;
    p.version_name = "v1.1.1.12";
    p.strategy = HookStrategy::CandidateBuilderDetour;
    p.exact_known_version = true;
    p.timestamp = 0x6b0174c1;
    p.image_size = 0x02092000;
    p.native_selection = true;
    p.can_call_input_state = false;
    p.has_page_size_field = false;
    p.hook_site_rva = 0x0101274b;
    p.detour_expected_bytes = {0x45, 0x84, 0xff, 0x75, 0x28};
    p.input_state_rva = 0x0105c410;
    p.assign_wide_rva = 0x00ed5760;
    p.build_syllables_rva = 0x00b27230;
    p.make_phrase_rva = 0x00f12060;
    p.insert_candidate_rva = 0x01159160;
    p.candidate_count_rva = 0x01256de0;
    p.ranked_result_offset = 0x3a0;
    return p;
}

DoubaoProfile ProfileV10023() {
    DoubaoProfile p;
    p.version_name = "v1.0.0.23";
    p.strategy = HookStrategy::PagingCountCallPatch;
    p.exact_known_version = true;
    p.timestamp = 0x6ae856b7;
    p.image_size = 0x01f8d000;
    p.native_selection = false;
    p.can_call_input_state = true;
    p.has_page_size_field = true;
    p.page_block_rva = 0x00f18ac0;
    p.hook_site_rva = 0x00f18ac0;
    p.count_call_offset = 3;
    p.input_state_rva = 0x00f9a2a0;
    p.assign_wide_rva = 0x00e31780;
    p.build_syllables_rva = 0x00a91b60;
    p.make_phrase_rva = 0x00e67420;
    p.insert_candidate_rva = 0x01052810;
    p.candidate_count_rva = 0x01053fc0;
    p.ranked_result_offset = 0x3a0;
    p.page_size_offset = 0x6a0;
    return p;
}

struct SectionSpan {
    const unsigned char* begin = nullptr;
    const unsigned char* end = nullptr;
};

SectionSpan ExecutableSection(const unsigned char* image) {
    SectionSpan span;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(image);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(image + dos->e_lfanew);
    const auto* section = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const bool executable = (section[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        if (executable && section[i].Misc.VirtualSize > 0x10000) {
            span.begin = image + section[i].VirtualAddress;
            span.end = span.begin + section[i].Misc.VirtualSize;
            break;
        }
    }
    return span;
}

const unsigned char* FindBytes(const SectionSpan& span, const unsigned char* needle,
                               std::size_t length) {
    if (!span.begin || !span.end || length == 0 ||
        static_cast<std::size_t>(span.end - span.begin) < length) {
        return nullptr;
    }
    const auto* limit = span.end - length;
    for (const auto* cursor = span.begin; cursor <= limit; ++cursor) {
        if (*cursor == needle[0] && std::memcmp(cursor, needle, length) == 0) {
            return cursor;
        }
    }
    return nullptr;
}

bool IsFunctionStart(const unsigned char* image, const unsigned char* address) {
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(image);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(image + dos->e_lfanew);
    const auto* section = IMAGE_FIRST_SECTION(nt);
    for (WORD index = 0; index < nt->FileHeader.NumberOfSections; ++index) {
        if (std::memcmp(section[index].Name, ".pdata", 7) != 0) {
            continue;
        }
        struct RuntimeFunction {
            DWORD begin;
            DWORD end;
            DWORD unwind;
        };
        const auto* begin =
            reinterpret_cast<const RuntimeFunction*>(image + section[index].VirtualAddress);
        const std::size_t count = section[index].Misc.VirtualSize / sizeof(RuntimeFunction);
        const auto rva = static_cast<DWORD>(address - image);
        std::size_t low = 0;
        std::size_t high = count;
        while (low < high) {
            const std::size_t mid = low + (high - low) / 2;
            if (begin[mid].begin < rva) {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        return low < count && begin[low].begin == rva;
    }
    return false;
}

bool MatchByPeHeaders(const IMAGE_NT_HEADERS64* nt, DoubaoProfile& out) {
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    switch (MatchExactDoubaoPe(nt->FileHeader.Machine, nt->FileHeader.TimeDateStamp,
                               nt->OptionalHeader.SizeOfImage)) {
        case ExactDoubaoVersion::V1_1_1_12:
            out = ProfileV11112();
            return true;
        case ExactDoubaoVersion::V1_0_0_23:
            out = ProfileV10023();
            return true;
        case ExactDoubaoVersion::Unsupported:
        default:
            out = DoubaoProfile{};
            return false;
    }
}

}  // namespace

bool DetectProfileFromImage(const unsigned char* image, DoubaoProfile& out) {
    if (!image) {
        return false;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(image);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(image + dos->e_lfanew);
    return MatchByPeHeaders(nt, out);
}

bool DetectProfileFromFile(const std::wstring& exe_path, DoubaoProfile& out) {
    if (exe_path.empty()) {
        return false;
    }
    HANDLE file = CreateFileW(exe_path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    unsigned char header[1024]{};
    DWORD read = 0;
    const BOOL ok = ReadFile(file, header, sizeof(header), &read, nullptr);
    CloseHandle(file);
    if (!ok || read < sizeof(IMAGE_DOS_HEADER)) {
        return false;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(header);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0 ||
        static_cast<std::size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > read) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(header + dos->e_lfanew);
    return MatchByPeHeaders(nt, out);
}

bool ResolveAndVerifyLayout(const unsigned char* image, DoubaoProfile& profile) {
    profile.verified = false;
    const SectionSpan span = ExecutableSection(image);
    if (!span.begin) {
        return false;
    }

    if (profile.strategy == HookStrategy::CandidateBuilderDetour) {
        const auto* site = image + profile.hook_site_rva;
        if (site < span.begin || site + profile.detour_expected_bytes.size() > span.end) {
            return false;
        }
        if (std::memcmp(site, profile.detour_expected_bytes.data(),
                        profile.detour_expected_bytes.size()) != 0) {
            return false;
        }
        profile.verified = true;
    } else if (profile.strategy == HookStrategy::PagingCountCallPatch) {
        const unsigned char count_probe[] = {0x48, 0x8b, 0x41, 0x10, 0x48, 0x2b, 0x41, 0x08};
        const auto* cursor = span.begin;
        int site_matches = 0;
        std::size_t matched_block_rva = 0;
        std::size_t matched_count_rva = 0;
        while (cursor && cursor + 8 <= span.end) {
            const auto* block =
                FindBytes(SectionSpan{cursor, span.end}, kPageBlockPrefix.data(),
                          kPageBlockPrefix.size());
            if (!block) {
                break;
            }
            std::int32_t displacement = 0;
            std::memcpy(&displacement, block + profile.count_call_offset + 1, sizeof(displacement));
            const auto* call_target = block + profile.count_call_offset + 5 + displacement;
            const bool inside =
                call_target > span.begin && call_target + sizeof(count_probe) <= span.end;
            const bool suffix_ok =
                block + kPageBlockSuffixOffset + kPageBlockSuffix.size() <= span.end &&
                std::memcmp(block + kPageBlockSuffixOffset, kPageBlockSuffix.data(),
                            kPageBlockSuffix.size()) == 0;
            if (inside && suffix_ok &&
                std::memcmp(call_target, count_probe, sizeof(count_probe)) == 0) {
                matched_block_rva = static_cast<std::size_t>(block - image);
                matched_count_rva = static_cast<std::size_t>(call_target - image);
                ++site_matches;
            }
            cursor = block + 1;
        }
        // Strict interface contract: hook site must be uniquely identified across .text.
        if (site_matches != 1) {
            return false;
        }
        profile.page_block_rva = matched_block_rva;
        profile.hook_site_rva = matched_block_rva;
        profile.candidate_count_rva = matched_count_rva;
        profile.verified = true;
    } else {
        return false;
    }

    struct FunctionPattern {
        std::size_t* slot;
        const unsigned char* bytes;
        std::size_t length;
    };
    const FunctionPattern patterns[] = {
        {&profile.input_state_rva, kInputStateBytes, sizeof(kInputStateBytes)},
        {&profile.assign_wide_rva, kAssignWideBytes, sizeof(kAssignWideBytes)},
        {&profile.build_syllables_rva, kBuildSyllablesBytes, sizeof(kBuildSyllablesBytes)},
        {&profile.make_phrase_rva, kMakePhraseBytes, sizeof(kMakePhraseBytes)},
        {&profile.insert_candidate_rva, kInsertCandidateBytes, sizeof(kInsertCandidateBytes)},
    };
    for (const auto& pattern : patterns) {
        const auto* expected = image + *pattern.slot;
        if (expected >= span.begin && expected + pattern.length <= span.end &&
            std::memcmp(expected, pattern.bytes, pattern.length) == 0) {
            continue;
        }
        const unsigned char* found = nullptr;
        int matches = 0;
        const auto* limit = span.end - pattern.length;
        for (const auto* cursor = span.begin; cursor <= limit; ++cursor) {
            if (std::memcmp(cursor, pattern.bytes, pattern.length) == 0 &&
                IsFunctionStart(image, cursor)) {
                found = cursor;
                ++matches;
            }
        }
        if (matches != 1) {
            profile.verified = false;
            return false;
        }
        *pattern.slot = static_cast<std::size_t>(found - image);
    }

    return profile.verified;
}

NativeFunctions BindNativeFunctions(const unsigned char* image, const DoubaoProfile& profile) {
    const auto base = reinterpret_cast<std::uintptr_t>(image);
    NativeFunctions fn;
    fn.input_state = reinterpret_cast<decltype(fn.input_state)>(base + profile.input_state_rva);
    fn.assign_wide = reinterpret_cast<decltype(fn.assign_wide)>(base + profile.assign_wide_rva);
    fn.build_syllables =
        reinterpret_cast<decltype(fn.build_syllables)>(base + profile.build_syllables_rva);
    fn.make_phrase = reinterpret_cast<decltype(fn.make_phrase)>(base + profile.make_phrase_rva);
    fn.insert_candidate =
        reinterpret_cast<decltype(fn.insert_candidate)>(base + profile.insert_candidate_rva);
    fn.candidate_count =
        reinterpret_cast<decltype(fn.candidate_count)>(base + profile.candidate_count_rva);
    return fn;
}

std::string CandidateTextUtf8(void* candidate) {
    if (!candidate) {
        return {};
    }
    auto* bytes = static_cast<unsigned char*>(candidate);
    const wchar_t* text = nullptr;
    std::size_t length = 0;
    if (auto* heap_text = *reinterpret_cast<const wchar_t* const*>(bytes + 0x198)) {
        text = heap_text;
        length = *reinterpret_cast<const std::uint32_t*>(bytes + 0x248);
    } else {
        text = reinterpret_cast<const wchar_t*>(bytes + 0x98);
        length = *reinterpret_cast<const std::size_t*>(bytes + 0x90);
    }
    if (!text || length == 0 || length > 256) {
        return {};
    }
    return common::WideToUtf8(text, length);
}

bool IsRemoteContractPatched(DWORD pid, HMODULE exe_base,
                             const ResolvedProfileSnapshot& contract) {
    if (!pid || !exe_base || contract.hook_site_rva == 0) {
        return false;
    }
    HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!process) {
        return false;
    }

    const auto base_addr = reinterpret_cast<std::uintptr_t>(exe_base);
    const auto site_addr = base_addr + contract.hook_site_rva;
    const auto strategy = static_cast<HookStrategy>(contract.strategy);
    bool patched = false;

    if (strategy == HookStrategy::CandidateBuilderDetour) {
        unsigned char patch[5]{};
        SIZE_T read = 0;
        std::uintptr_t relay_target = 0;
        if (ReadProcessMemory(process, reinterpret_cast<const void*>(site_addr), patch,
                              sizeof(patch), &read) &&
            read == sizeof(patch) &&
            ValidateDetourPatch(patch, sizeof(patch), site_addr, relay_target)) {
            unsigned char relay_bytes[kDetourRelayPrologue.size()]{};
            SIZE_T relay_read = 0;
            patched = ReadProcessMemory(process, reinterpret_cast<const void*>(relay_target),
                                        relay_bytes, sizeof(relay_bytes), &relay_read) &&
                      MatchesDetourRelayPrologue(relay_bytes, relay_read);
        }
    } else if (strategy == HookStrategy::PagingCountCallPatch) {
        unsigned char block[8]{};
        SIZE_T read = 0;
        if (ReadProcessMemory(process, reinterpret_cast<const void*>(site_addr), block,
                              sizeof(block), &read) &&
            read == sizeof(block)) {
            const auto orig_target = base_addr + contract.candidate_count_rva;
            std::uintptr_t relay_target = 0;
            if (ValidatePagingCallBlockPatch(block, site_addr, contract.count_call_offset,
                                             orig_target, relay_target)) {
                unsigned char relay_bytes[9]{};
                SIZE_T relay_read = 0;
                if (ReadProcessMemory(process, reinterpret_cast<const void*>(relay_target),
                                      relay_bytes, sizeof(relay_bytes), &relay_read) &&
                    relay_read == sizeof(relay_bytes)) {
                    patched = MatchesPagingRelayPrologue(relay_bytes);
                }
            }
        }
    }

    CloseHandle(process);
    return patched;
}

bool IsRemoteHookSitePatched(DWORD pid, HMODULE exe_base, const DoubaoProfile& profile) {
    ResolvedProfileSnapshot snap;
    snap.verified = profile.verified;
    snap.pid = pid;
    snap.strategy = static_cast<std::int32_t>(profile.strategy);
    snap.native_selection = profile.native_selection;
    snap.count_call_offset = profile.count_call_offset;
    snap.hook_site_rva = profile.hook_site_rva;
    snap.candidate_count_rva = profile.candidate_count_rva;
    return IsRemoteContractPatched(pid, exe_base, snap);
}

}  // namespace doubao_table::target

#endif
