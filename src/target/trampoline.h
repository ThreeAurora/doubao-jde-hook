#pragma once

#ifdef _WIN64
#include <windows.h>

#include <array>
#include <cstddef>

namespace doubao_table::target {

enum class PatchInstallStage : unsigned {
    NotRun, OriginalBytes, Allocation, RelayProtection, SiteProtection,
    PinModule, CompareOriginal, Installed
};

using DetourCallback = void (*)(const unsigned char* rcx_engine, const unsigned char* rdx_state);
using CountCallback = std::size_t (*)(void* result, const unsigned char* engine);

// Allocate a writable memory page within +-2 GiB of `near_address` for rel32 jmp/call.
void* AllocateRelayNear(const unsigned char* near_address, DWORD& error);

// Install a 5-byte `jmp rel32` detour at `site`, saving all volatile GPRs,
// RFLAGS, and XMM0..XMM5, invoking `callback(rcx, rdx)`, restoring registers,
// and cleanly relocating the overwritten 5-byte instruction sequence (including
// short conditional branches `jcc rel8` such as `75 28`!).
DWORD InstallDetour5(HMODULE pin_module, unsigned char* site,
                     const std::array<unsigned char, 5>& original_bytes,
                     DetourCallback callback, const unsigned char*& installed_relay,
                     PatchInstallStage* observation = nullptr);

// Install the v1.0.0.23 8-byte atomic call-block patch (`mov rcx,rsi; call rel32`).
DWORD InstallPagingCallPatch(HMODULE pin_module, unsigned char* block,
                             std::size_t call_offset, const unsigned char* original_target,
                             CountCallback callback, const unsigned char*& installed_relay,
                     PatchInstallStage* observation = nullptr);

}  // namespace doubao_table::target
#endif
