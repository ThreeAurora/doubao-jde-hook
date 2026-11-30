#include "common/log.h"
#include "common/win_util.h"
#include "core/scheme.h"
#include "ipc/control_block.h"
#include "loader/diag_collector.h"
#include "loader/injector.h"
#include "loader/keyboard.h"
#include "loader/payload.h"
#include "loader/settings.h"
#include "loader/tray.h"

#ifdef _WIN64
#include <shellapi.h>
#include <windows.h>

#include <cstdint>
#include <filesystem>
#include <string>

namespace {

std::wstring ExecutablePath() {
    wchar_t path[MAX_PATH];
    const DWORD length = GetModuleFileNameW(nullptr, path, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) {
        return {};
    }
    return std::wstring(path, length);
}

bool IsAdministrator() {
    BOOL admin = FALSE;
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    PSID sid = nullptr;
    if (AllocateAndInitializeSid(&authority, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &sid)) {
        CheckTokenMembership(nullptr, sid, &admin);
        FreeSid(sid);
    }
    return admin != FALSE;
}

struct TokenIdentity {
    DWORD integrity = 0;
    DWORD elevated = 0;
};

TokenIdentity ReadTokenIdentity() {
    TokenIdentity identity;
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return identity;
    }
    DWORD size = 0;
    TOKEN_ELEVATION elevation{};
    if (GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size)) {
        identity.elevated = elevation.TokenIsElevated;
    }
    alignas(void*) unsigned char buffer[256]{};
    if (GetTokenInformation(token, TokenIntegrityLevel, buffer, sizeof(buffer), &size)) {
        const auto* label = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(buffer);
        const auto count = *GetSidSubAuthorityCount(label->Label.Sid);
        if (count) {
            identity.integrity = *GetSidSubAuthority(label->Label.Sid, count - 1);
        }
    }
    CloseHandle(token);
    return identity;
}

DWORD ReadOsBuild() {
    using VersionFn = LONG(WINAPI*)(OSVERSIONINFOW*);
    const auto module = GetModuleHandleW(L"ntdll.dll");
    const auto query = reinterpret_cast<VersionFn>(GetProcAddress(module, "RtlGetVersion"));
    OSVERSIONINFOW version{};
    version.dwOSVersionInfoSize = sizeof(version);
    return query && query(&version) == 0 ? version.dwBuildNumber : 0;
}

}  // namespace

int WINAPI WinMain(HINSTANCE instance, HINSTANCE, LPSTR, int) {
    using namespace doubao_table;

    const std::wstring exe_path = ExecutablePath();
    if (exe_path.empty()) {
        return 1;
    }
    if (!IsAdministrator()) {
        const HINSTANCE res =
            ShellExecuteW(nullptr, L"runas", exe_path.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        return reinterpret_cast<std::intptr_t>(res) > 32 ? 0 : 1;
    }

    const std::wstring app_dir = common::ModuleDirectoryOf(nullptr);
    using common::DiagCode;
    using common::EmitDiagEvent;
    using core::DiagEventId;
    using core::DiagLevel;
    loader::ServiceManager::TerminateStaleLoaders();

    HANDLE tray_mutex = CreateMutexW(nullptr, FALSE, ipc::kTrayMutex);
    if (!tray_mutex) {
        return 1;
    }
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(tray_mutex);
        return 0;
    }

    loader::PayloadPaths payload;
    const bool resolved = loader::ResolvePayload(app_dir, exe_path, payload);
    ipc::ControlOwner control;
    DWORD ctrl_err = ERROR_SUCCESS;
    if (!control.Start(resolved ? std::wstring_view(payload.data_dir) : std::wstring_view{},
                       ctrl_err)) {
        const auto message = L"无法建立挂接共享内存，错误码 " + std::to_wstring(ctrl_err);
        MessageBoxW(nullptr, message.c_str(), L"豆包简单鹤", MB_ICONERROR);
        CloseHandle(tray_mutex);
        return 4;
    }

    loader::DiagCollector diagnostics(control);
    // Single developer switch for the diagnostic tray entries and on-disk logs.
    // Public builds ship without this registry value, so diagnostics stay off.
    const bool diagnostics_enabled = loader::ReadSetting(L"DeveloperMode", 0) != 0;
    const bool diag_started = diagnostics_enabled && diagnostics.Start(app_dir);
    common::FlushLoaderDiagnostics(control);
    EmitDiagEvent(&control, DiagEventId::IpcOwnerStart, DiagLevel::Info,
                  {control.reused_mapping(), control.security_mask(), ctrl_err,
                   sizeof(ipc::ControlBlock), ipc::kProtocolVersion});
    if (diagnostics_enabled && !diag_started) {
        EmitDiagEvent(&control, DiagEventId::LoaderOperation, DiagLevel::Error,
                      {DiagCode(core::LoaderOperationKind::StartDiagnostics), false,
                       diagnostics.LastWriteError()});
    }
    const auto finish = [&](int result) {
        control.SetInsertEnabled(false);
        control.StopExternalDiagnostics();
        EmitDiagEvent(&control, DiagEventId::SessionEnd, DiagLevel::Info,
                      {common::DiagCode(result)});
        diagnostics.Stop();
        CloseHandle(tray_mutex);
        return result;
    };

    EmitDiagEvent(&control, DiagEventId::PayloadResolve,
                  resolved ? DiagLevel::Info : DiagLevel::Error,
                  {DiagCode(payload.source), payload.error, payload.extracted, payload.reused});
    core::Scheme scheme = core::DefaultJdeScheme();
    const bool scheme_loaded = resolved && core::LoadSchemeOverridesFile(
                                               std::filesystem::path(payload.scheme_path), scheme);
    diagnostics.SetSessionPaths(app_dir, payload.payload_dir, payload.scheme_path);
    const auto token = ReadTokenIdentity();
    DWORD windows_session = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &windows_session);
    EmitDiagEvent(&control, DiagEventId::SessionStart,
                  resolved ? DiagLevel::Info : DiagLevel::Error,
                  {core::kDiagBuild, DiagCode(payload.source), token.integrity, token.elevated,
                   windows_session, scheme_loaded, ReadOsBuild(), !app_dir.empty()});
    if (!resolved) {
        MessageBoxW(nullptr, L"缺少内置挂接文件", L"豆包简单鹤", MB_ICONERROR);
        return finish(2);
    }

    const bool single_char = loader::ReadSetting(L"SingleChar", 0) != 0;
    const bool disabled = loader::ReadSetting(L"Disabled", 0) != 0;
    const bool bridge =
        loader::ReadSetting(L"FullPinyinBridge", scheme.full_pinyin_bridge ? 1 : 0) != 0;
    control.SetSingleChar(single_char);
    control.SetInsertEnabled(!disabled);
    control.SetAliasEnabled(!scheme.pair_aliases.empty());
    control.SetFullPinyinBridge(bridge);
    namespace features = core::SettingsFeatureMask;
    const unsigned feature_mask = (!disabled ? features::kInsertEnabled : 0u) |
                                  (single_char ? features::kSingleChar : 0u) |
                                  (!scheme.pair_aliases.empty() ? features::kAliases : 0u) |
                                  (bridge ? features::kBridge : 0u);
    EmitDiagEvent(&control, DiagEventId::SettingsEffective, DiagLevel::Info,
                  {feature_mask, DiagCode(core::SettingsSource::Startup)});

    HMODULE local_module = LoadLibraryW(payload.dll_path.c_str());
    if (!local_module) {
        EmitDiagEvent(
            &control, DiagEventId::LoaderOperation, DiagLevel::Error,
            {DiagCode(core::LoaderOperationKind::LoadLocalModule), false, GetLastError()});
        return finish(1);
    }

    int exit_code;
    {
        loader::ServiceManager service(payload.dll_path, &control);
        service.SetLocalModule(local_module);
        loader::KeyboardProcessor keyboard(scheme, std::filesystem::path(payload.table_path),
                                           &control, &service);
        loader::TrayApp tray(exe_path, &control, &service, &keyboard, diagnostics);
        exit_code = tray.Run(instance);

        control.SetInsertEnabled(false);
        service.RestartImeServiceForUnload();
    }
    FreeLibrary(local_module);
    return finish(exit_code);
}
#else
int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR, int) { return 0; }
#endif
