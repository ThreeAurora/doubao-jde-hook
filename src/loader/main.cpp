#include "common/log.h"
#include "common/win_util.h"
#include "core/scheme.h"
#include "ipc/control_block.h"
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

}  // namespace

int WINAPI WinMain(HINSTANCE instance, HINSTANCE, LPSTR, int) {
    using namespace doubao_table;

    const std::wstring exe_path = ExecutablePath();
    if (exe_path.empty()) {
        return 1;
    }
    if (!IsAdministrator()) {
        const HINSTANCE res = ShellExecuteW(nullptr, L"runas", exe_path.c_str(), nullptr, nullptr,
                                            SW_SHOWNORMAL);
        return reinterpret_cast<std::intptr_t>(res) > 32 ? 0 : 1;
    }

    const std::wstring app_dir = common::ModuleDirectoryOf(nullptr);
    common::FileLogger logger;
    logger.Configure(app_dir, L"doubao-table-diag.log", true);
    logger.Log("loader", "start app_dir=%ls", app_dir.c_str());

    loader::ServiceManager::TerminateStaleLoaders(&logger);

    HANDLE tray_mutex = CreateMutexW(nullptr, FALSE, ipc::kTrayMutex);
    if (!tray_mutex) {
        return 1;
    }
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(tray_mutex);
        return 0;
    }

    loader::PayloadPaths payload;
    if (!loader::ResolvePayload(app_dir, exe_path, payload)) {
        MessageBoxW(nullptr, L"缺少内置挂接文件", L"豆包简单鹤", MB_ICONERROR);
        CloseHandle(tray_mutex);
        return 2;
    }
    loader::PropagateDiagFlag(app_dir, payload.payload_dir);

    core::Scheme scheme = core::DefaultJdeScheme();
    core::LoadSchemeOverridesFile(std::filesystem::path(payload.scheme_path), scheme);

    ipc::ControlOwner control;
    DWORD ctrl_err = ERROR_SUCCESS;
    if (!control.Start(ctrl_err)) {
        logger.Log("loader", "control start failed err=%lu", ctrl_err);
        CloseHandle(tray_mutex);
        return 4;
    }

    const bool single_char = loader::ReadSetting(L"SingleChar", 0) != 0;
    const bool disabled = loader::ReadSetting(L"Disabled", 0) != 0;
    const bool bridge =
        loader::ReadSetting(L"FullPinyinBridge", scheme.full_pinyin_bridge ? 1 : 0) != 0;
    control.SetSingleChar(single_char);
    control.SetInsertEnabled(!disabled);
    control.SetAliasEnabled(!scheme.pair_aliases.empty());
    control.SetFullPinyinBridge(bridge);

    if (loader::IsAutoStartEnabled()) {
        loader::SetAutoStart(exe_path, true);
    }

    HMODULE local_module = LoadLibraryW(payload.dll_path.c_str());
    if (!local_module) {
        logger.Log("loader", "LoadLibraryW failed err=%lu", GetLastError());
        CloseHandle(tray_mutex);
        return 1;
    }

    loader::ServiceManager service(app_dir, payload.dll_path, &control, &logger);
    service.SetLocalModule(local_module);

    loader::KeyboardProcessor keyboard(scheme, std::filesystem::path(payload.table_path), &control,
                                       &service, &logger);
    if (!keyboard.InstallHook()) {
        logger.Log("loader", "SetWindowsHookExW WH_KEYBOARD_LL failed err=%lu", GetLastError());
    }

    loader::TrayApp tray(exe_path, &control, &service, &keyboard);
    const int exit_code = tray.Run(instance);

    control.SetInsertEnabled(false);
    keyboard.UninstallHook();
    service.RestartImeServiceForUnload();
    FreeLibrary(local_module);
    CloseHandle(tray_mutex);
    return exit_code;
}
#else
int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR, int) {
    return 0;
}
#endif
