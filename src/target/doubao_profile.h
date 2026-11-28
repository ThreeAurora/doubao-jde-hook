#pragma once

#ifdef _WIN64
#include <windows.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace doubao_table::target {

enum class HookStrategy {
    Unknown,
    PagingCountCallPatch,   // Doubao v1.0.0.23
    CandidateBuilderDetour, // Doubao v1.1.1.12
};

// Single source of truth for Doubao ImeService.exe binary layout & capabilities.
// Shared by both Loader (health check, native selection check) and Service Hook.
struct DoubaoProfile {
    const char* version_name = "unknown";
    HookStrategy strategy = HookStrategy::Unknown;
    bool exact_known_version = false;

    DWORD timestamp = 0;
    DWORD image_size = 0;

    bool native_selection = false;       // Does Doubao handle ;/' natively?
    bool can_call_input_state = false;   // False on v1.1.1.12 (re-entering deadlocks!)
    bool has_page_size_field = false;    // False on v1.1.1.12 (avoids reading engine+0!)

    // Hook site RVAs and expected signatures.
    std::size_t hook_site_rva = 0;
    std::array<unsigned char, 5> detour_expected_bytes{};
    std::size_t page_block_rva = 0;
    std::size_t count_call_offset = 3;

    // Native engine function RVAs.
    std::size_t input_state_rva = 0;
    std::size_t assign_wide_rva = 0;
    std::size_t build_syllables_rva = 0;
    std::size_t make_phrase_rva = 0;
    std::size_t insert_candidate_rva = 0;
    std::size_t candidate_count_rva = 0;

    // Engine struct field offsets.
    std::size_t ranked_result_offset = 0x3a0;
    std::size_t page_size_offset = 0;

    bool verified = false;
};

// MSVC release-build ABI layouts used by Doubao ImeService.exe.
template <typename Char>
struct NativeString {
    union {
        Char local[16 / sizeof(Char)];
        const Char* heap;
    } storage{};
    std::size_t size = 0;
    std::size_t capacity = 16 / sizeof(Char) - 1;

    const Char* data() const {
        return capacity < 16 / sizeof(Char) ? storage.local : storage.heap;
    }
};

struct NativeSyllables {
    std::uint16_t* begin = nullptr;
    std::uint16_t* end = nullptr;
    std::uint16_t* limit = nullptr;
};

static_assert(sizeof(wchar_t) == 2);
static_assert(sizeof(NativeString<char>) == 32);
static_assert(sizeof(NativeString<wchar_t>) == 32);
static_assert(sizeof(NativeSyllables) == 24);

struct NativeFunctions {
    const NativeString<char>* (*input_state)() = nullptr;
    void (*assign_wide)(NativeString<wchar_t>*, const wchar_t*, std::size_t) = nullptr;
    void (*build_syllables)(NativeSyllables*, const std::uint16_t*, const std::uint16_t*) = nullptr;
    void* (*make_phrase)(NativeString<wchar_t>*, NativeSyllables*, std::uint16_t,
                         const NativeString<char>*) = nullptr;
    void (*insert_candidate)(void*, unsigned int, void*) = nullptr;
    std::size_t (*candidate_count)(const void*) = nullptr;
};

// Inspect PE headers in memory or on disk to select the matching profile.
bool DetectProfileFromImage(const unsigned char* image, DoubaoProfile& out);
bool DetectProfileFromFile(const std::wstring& exe_path, DoubaoProfile& out);

// Validate hook site bytes and resolve native function addresses (with .pdata fallback).
struct LayoutObservation {
    unsigned stage = 0;
    unsigned matches = 0;
};
bool ResolveAndVerifyLayout(const unsigned char* image, DoubaoProfile& profile,
                            LayoutObservation* observation = nullptr);

// Bind function pointers from a verified profile.
NativeFunctions BindNativeFunctions(const unsigned char* image, const DoubaoProfile& profile);

// Read UTF-8 text from a native Doubao candidate object pointer.
std::string CandidateTextUtf8(void* candidate);

// Check the remote ImeService patch and its relay prologue.
bool IsRemoteHookSitePatched(DWORD pid, HMODULE exe_base, const DoubaoProfile& profile);
struct PatchObservation {
    DWORD error = ERROR_SUCCESS;
    std::size_t site_read = 0;
    std::size_t relay_read = 0;
    unsigned stage = 0;
};
bool IsRemoteContractPatched(DWORD pid, HMODULE exe_base,
                             const struct ResolvedProfileSnapshot& contract,
                             PatchObservation* observation = nullptr);

}  // namespace doubao_table::target
#endif
