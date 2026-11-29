#pragma once

#ifdef _WIN32
#include "core/diag_event.h"

#include <windows.h>

#include <initializer_list>
#include <type_traits>

namespace doubao_table::ipc {
class ControlOwner;
class ControlView;
}  // namespace doubao_table::ipc

namespace doubao_table::common {

class DiagLastErrorGuard {
public:
    DiagLastErrorGuard() noexcept : saved_(GetLastError()) {}
    ~DiagLastErrorGuard() { SetLastError(saved_); }

private:
    DWORD saved_;
};

using DiagFields = std::initializer_list<std::uint64_t>;

template <typename T>
constexpr std::uint64_t DiagCode(T value) noexcept {
    static_assert(std::is_enum_v<T> || std::is_integral_v<T>);
    return static_cast<std::uint64_t>(value);
}

std::uint64_t QueryQpcNow() noexcept;
std::uint64_t QpcElapsedUs(std::uint64_t start, std::uint64_t end,
                           std::uint64_t frequency) noexcept;
std::uint64_t ProcessCreationTime() noexcept;
std::uint64_t DiagWindowId(std::uint64_t window, std::uint64_t session) noexcept;

void EmitDiagEvent(const ipc::ControlOwner* owner, core::DiagEventId id, core::DiagLevel level,
                   DiagFields fields = {}, std::uint16_t flags = 0) noexcept;
void EmitDiagEvent(const ipc::ControlView& view, core::DiagRole role, core::DiagEventId id,
                   core::DiagLevel level, DiagFields fields = {}, std::uint16_t flags = 0) noexcept;
void ObserveDiagView(const ipc::ControlView& view, core::DiagRole role) noexcept;
void FlushLoaderDiagnostics(const ipc::ControlOwner& owner) noexcept;
void BufferDiagEvent(core::DiagRole role, core::DiagEventId id, core::DiagLevel level,
                     DiagFields fields = {}) noexcept;

}  // namespace doubao_table::common
#endif
