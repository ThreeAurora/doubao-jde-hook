#include "target/trampoline.h"

#ifdef _WIN64

#include "target/patch_verify.h"

#include <algorithm>
#include <climits>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <vector>

namespace doubao_table::target {
namespace {

template <std::size_t Size>
bool HasOriginalBytes(const unsigned char* site, const std::array<unsigned char, Size>& original) {
    std::array<unsigned char, Size> actual;
    return ReadProcessMemory(GetCurrentProcess(), site, actual.data(), actual.size(), nullptr) &&
           actual == original;
}

void AppendAbsoluteJump(std::vector<unsigned char>& code, std::uintptr_t target) {
    code.insert(code.end(), {0xff, 0x25, 0x00, 0x00, 0x00, 0x00});
    const auto* bytes = reinterpret_cast<const unsigned char*>(&target);
    code.insert(code.end(), bytes, bytes + sizeof(target));
}

bool PinHookModule(HMODULE module) {
    HMODULE pinned = nullptr;
    return GetModuleHandleExW(
               GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
               reinterpret_cast<LPCWSTR>(module), &pinned) != FALSE;
}

}  // namespace

void* AllocateRelayNear(const unsigned char* near_address, DWORD& error) {
    SYSTEM_INFO system{};
    GetSystemInfo(&system);
    const auto ip = reinterpret_cast<std::uintptr_t>(near_address);
    const auto granularity = static_cast<std::uintptr_t>(system.dwAllocationGranularity);
    constexpr auto distance = static_cast<std::uintptr_t>(INT32_MAX);
    const auto bottom = reinterpret_cast<std::uintptr_t>(system.lpMinimumApplicationAddress);
    auto cursor = ip > distance ? std::max(bottom, ip - distance) : bottom;
    const auto top = std::min(ip + distance,
                              reinterpret_cast<std::uintptr_t>(system.lpMaximumApplicationAddress));
    const auto page_size = system.dwPageSize;

    MEMORY_BASIC_INFORMATION region{};
    error = ERROR_NOT_ENOUGH_MEMORY;
    while (cursor < top) {
        if (!VirtualQuery(reinterpret_cast<void*>(cursor), &region, sizeof(region))) {
            error = GetLastError();
            break;
        }
        const auto end = reinterpret_cast<std::uintptr_t>(region.BaseAddress) + region.RegionSize;
        const auto aligned = (cursor + granularity - 1) & ~(granularity - 1);
        if (region.State == MEM_FREE && aligned < top && aligned < end &&
            end - aligned >= page_size) {
            if (void* page = VirtualAlloc(reinterpret_cast<void*>(aligned), page_size,
                                          MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)) {
                return page;
            }
            error = GetLastError();
        }
        cursor = end;
    }
    return nullptr;
}

DWORD InstallDetour5(HMODULE pin_module, unsigned char* site,
                     const std::array<unsigned char, 5>& original_bytes, DetourCallback callback,
                     const unsigned char*& installed_relay, PatchInstallStage* observation) {
    const auto note = [observation](PatchInstallStage stage) {
        if (observation) {
            *observation = stage;
        }
    };
    note(PatchInstallStage::OriginalBytes);
    if (!HasOriginalBytes(site, original_bytes)) {
        return ERROR_INVALID_DATA;
    }

    note(PatchInstallStage::Allocation);
    DWORD error = ERROR_SUCCESS;
    void* relay = AllocateRelayNear(site + original_bytes.size(), error);
    if (!relay) {
        return error;
    }

    std::vector<unsigned char> code;
    code.reserve(224);
    auto byte = [&](unsigned char value) { code.push_back(value); };
    auto bytes = [&](std::initializer_list<unsigned char> values) {
        code.insert(code.end(), values);
    };

    // Save frame pointer, volatile GPRs, and RFLAGS.
    code.insert(code.end(), kDetourRelayPrologue.begin(), kDetourRelayPrologue.end());
    bytes({0x50, 0x51, 0x52, 0x56, 0x57, 0x41, 0x50, 0x41, 0x51, 0x49, 0x52, 0x41, 0x53});
    byte(0x9c);  // pushfq

    // Align stack to 16 bytes, allocate 0x20 shadow space + 6 * 16 bytes for XMM0..XMM5.
    bytes({0x48, 0x83, 0xe4, 0xf0});
    bytes({0x48, 0x81, 0xec, 0x80, 0x00, 0x00, 0x00});
    const unsigned char save_xmm[6][5] = {
        {0xf3, 0x0f, 0x7f, 0x44, 0x24}, {0xf3, 0x0f, 0x7f, 0x4c, 0x24},
        {0xf3, 0x0f, 0x7f, 0x54, 0x24}, {0xf3, 0x0f, 0x7f, 0x5c, 0x24},
        {0xf3, 0x0f, 0x7f, 0x64, 0x24}, {0xf3, 0x0f, 0x7f, 0x6c, 0x24},
    };
    for (int i = 0; i < 6; ++i) {
        code.insert(code.end(), save_xmm[i], save_xmm[i] + 5);
        byte(static_cast<unsigned char>(0x20 + i * 16));
    }

    // Invoke callback(rcx = rdi_engine, rdx = rsi_state) matching v1.1.1.12 site registers.
    bytes({0x48, 0x89, 0xf9});  // mov rcx, rdi
    bytes({0x48, 0x89, 0xf2});  // mov rdx, rsi
    const auto destination = reinterpret_cast<std::uintptr_t>(callback);
    bytes({0x48, 0xb8});  // mov rax, imm64
    const auto* dest_bytes = reinterpret_cast<const unsigned char*>(&destination);
    code.insert(code.end(), dest_bytes, dest_bytes + sizeof(destination));
    bytes({0xff, 0xd0});  // call rax

    // Restore XMM5..XMM0, RFLAGS, GPRs, and RBP.
    const unsigned char load_xmm[6][5] = {
        {0xf3, 0x0f, 0x6f, 0x44, 0x24}, {0xf3, 0x0f, 0x6f, 0x4c, 0x24},
        {0xf3, 0x0f, 0x6f, 0x54, 0x24}, {0xf3, 0x0f, 0x6f, 0x5c, 0x24},
        {0xf3, 0x0f, 0x6f, 0x64, 0x24}, {0xf3, 0x0f, 0x6f, 0x6c, 0x24},
    };
    for (int i = 5; i >= 0; --i) {
        code.insert(code.end(), load_xmm[i], load_xmm[i] + 5);
        byte(static_cast<unsigned char>(0x20 + i * 16));
    }
    bytes({0x48, 0x8d, 0x65, 0xb0});  // lea rsp, [rbp - 0x50]
    byte(0x9d);                       // popfq
    bytes({0x41, 0x5b, 0x49, 0x5a, 0x41, 0x59, 0x41, 0x58, 0x5f, 0x5e, 0x5a, 0x59, 0x58});
    byte(0x5d);  // pop rbp

    // Replay overwritten instructions with proper branch relocation!
    // If bytes[3] is a short conditional jump (jcc rel8: 0x70..0x7F), relocate
    // its branch target to an absolute indirect jump so taken branches never
    // jump into uninitialized relay memory.
    const auto fallthrough_addr = reinterpret_cast<std::uintptr_t>(site + original_bytes.size());
    if (original_bytes[3] >= 0x70 && original_bytes[3] <= 0x7f) {
        const auto rel8 = static_cast<std::int8_t>(original_bytes[4]);
        const auto taken_addr = static_cast<std::uintptr_t>(
            reinterpret_cast<std::intptr_t>(site + original_bytes.size()) + rel8);
        // Emit first 3 bytes (e.g. `test r15b, r15b`), then `jcc +14` skipping fallthrough jmp.
        code.insert(code.end(), original_bytes.begin(), original_bytes.begin() + 3);
        byte(original_bytes[3]);
        byte(0x0e);  // skip 14-byte fallthrough jump below
        AppendAbsoluteJump(code, fallthrough_addr);
        AppendAbsoluteJump(code, taken_addr);
    } else {
        code.insert(code.end(), original_bytes.begin(), original_bytes.end());
        AppendAbsoluteJump(code, fallthrough_addr);
    }

    std::memcpy(relay, code.data(), code.size());

    DWORD old_relay_prot = 0;
    note(PatchInstallStage::RelayProtection);
    if (!VirtualProtect(relay, code.size(), PAGE_EXECUTE_READ, &old_relay_prot)) {
        error = GetLastError();
        VirtualFree(relay, 0, MEM_RELEASE);
        return error;
    }
    FlushInstructionCache(GetCurrentProcess(), relay, code.size());

    DWORD old_site_prot = 0;
    note(PatchInstallStage::SiteProtection);
    if (!VirtualProtect(site, original_bytes.size(), PAGE_EXECUTE_READWRITE, &old_site_prot)) {
        error = GetLastError();
        VirtualFree(relay, 0, MEM_RELEASE);
        return error;
    }

    error = ERROR_SUCCESS;
    note(PatchInstallStage::PinModule);
    if (!PinHookModule(pin_module)) {
        error = GetLastError();
    } else if (std::memcmp(site, original_bytes.data(), original_bytes.size()) != 0) {
        note(PatchInstallStage::CompareOriginal);
        error = ERROR_INVALID_DATA;
    } else {
        const auto displacement = static_cast<std::int32_t>(
            reinterpret_cast<std::intptr_t>(relay) - reinterpret_cast<std::intptr_t>(site) - 5);
        std::array<unsigned char, 5> patch{};
        patch[0] = 0xe9;
        std::memcpy(patch.data() + 1, &displacement, sizeof(displacement));
        std::memcpy(site, patch.data(), patch.size());
    }

    DWORD unused = 0;
    VirtualProtect(site, original_bytes.size(), old_site_prot, &unused);
    if (error != ERROR_SUCCESS) {
        VirtualFree(relay, 0, MEM_RELEASE);
        return error;
    }
    FlushInstructionCache(GetCurrentProcess(), site, original_bytes.size());
    note(PatchInstallStage::Installed);
    installed_relay = static_cast<const unsigned char*>(relay);
    return ERROR_SUCCESS;
}

DWORD InstallPagingCallPatch(HMODULE pin_module, unsigned char* block, std::size_t call_offset,
                             const unsigned char* original_target, CountCallback callback,
                             const unsigned char*& installed_relay,
                             PatchInstallStage* observation) {
    const auto note = [observation](PatchInstallStage stage) {
        if (observation) {
            *observation = stage;
        }
    };
    note(PatchInstallStage::OriginalBytes);
    if (call_offset != 3) {
        return ERROR_INVALID_DATA;
    }
    const auto* return_address = block + call_offset + 5;
    std::array<unsigned char, 8> original{};
    std::copy(kPagingCallPrefix.begin(), kPagingCallPrefix.end(), original.begin());
    const auto original_disp = static_cast<std::int32_t>(original_target - return_address);
    std::memcpy(original.data() + call_offset + 1, &original_disp, sizeof(original_disp));
    if (!HasOriginalBytes(block, original)) {
        return ERROR_INVALID_DATA;
    }

    note(PatchInstallStage::Allocation);
    DWORD error = ERROR_SUCCESS;
    void* page = AllocateRelayNear(return_address, error);
    if (!page) {
        return error;
    }

    // RCX already holds `result`; pass `engine` (RDI) as RDX.
    unsigned char relay[] = {
        0x48, 0x8b, 0xd7,           // mov rdx, rdi
        0xff, 0x25, 0,    0, 0, 0,  // jmp qword ptr [rip]
        0,    0,    0,    0, 0, 0, 0, 0,
    };
    const auto destination = reinterpret_cast<std::uintptr_t>(callback);
    std::memcpy(relay + sizeof(relay) - sizeof(destination), &destination, sizeof(destination));
    std::memcpy(page, relay, sizeof(relay));

    DWORD unused = 0;
    note(PatchInstallStage::RelayProtection);
    if (!VirtualProtect(page, sizeof(relay), PAGE_EXECUTE_READ, &unused)) {
        error = GetLastError();
        VirtualFree(page, 0, MEM_RELEASE);
        return error;
    }
    FlushInstructionCache(GetCurrentProcess(), page, sizeof(relay));

    auto replacement = original;
    const auto displacement = static_cast<std::int32_t>(
        reinterpret_cast<std::intptr_t>(page) - reinterpret_cast<std::intptr_t>(return_address));
    std::memcpy(replacement.data() + call_offset + 1, &displacement, sizeof(displacement));

    DWORD old_prot = 0;
    note(PatchInstallStage::SiteProtection);
    if (!VirtualProtect(block, replacement.size(), PAGE_EXECUTE_READWRITE, &old_prot)) {
        error = GetLastError();
        VirtualFree(page, 0, MEM_RELEASE);
        return error;
    }

    error = ERROR_SUCCESS;
    note(PatchInstallStage::PinModule);
    if (!PinHookModule(pin_module)) {
        error = GetLastError();
    } else {
        note(PatchInstallStage::CompareOriginal);
        LONG64 expected = 0;
        LONG64 desired = 0;
        std::memcpy(&expected, original.data(), sizeof(expected));
        std::memcpy(&desired, replacement.data(), sizeof(desired));
        if (InterlockedCompareExchange64(reinterpret_cast<volatile LONG64*>(block), desired,
                                         expected) != expected) {
            error = ERROR_INVALID_DATA;
        }
    }

    VirtualProtect(block, replacement.size(), old_prot, &unused);
    if (error != ERROR_SUCCESS) {
        VirtualFree(page, 0, MEM_RELEASE);
        return error;
    }
    FlushInstructionCache(GetCurrentProcess(), block, replacement.size());
    note(PatchInstallStage::Installed);
    installed_relay = static_cast<const unsigned char*>(page);
    return ERROR_SUCCESS;
}

}  // namespace doubao_table::target

#endif
