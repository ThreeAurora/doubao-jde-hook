#include "client/client_hook.h"
#include "service/service_hook.h"

#ifdef _WIN32
#include <windows.h>

#ifdef _WIN64
extern "C" __declspec(dllexport) DWORD WINAPI DoubaoTableInitialize() {
    return doubao_table::service::EnsureServiceHook(doubao_table::client::SelfModule());
}
#endif

extern "C" __declspec(dllexport) LRESULT CALLBACK DoubaoTableHookProc(int code, WPARAM wparam,
                                                                       LPARAM lparam) {
    if (code >= 0) {
#ifdef _WIN64
        if (doubao_table::service::IsImeServiceProcess()) {
            doubao_table::service::EnsureServiceHook(doubao_table::client::SelfModule());
        } else
#endif
        {
            if (const auto* msg = reinterpret_cast<const MSG*>(lparam);
                msg && wparam == PM_REMOVE) {
                const UINT message = msg->message;
                unsigned category = 0;
                switch (message) {
                    case WM_KEYDOWN: case WM_KEYUP: case WM_CHAR: category = 1; break;
                    case WM_SETFOCUS: case WM_KILLFOCUS: category = 2; break;
                    case WM_IME_STARTCOMPOSITION: category = 3; break;
                    case WM_IME_ENDCOMPOSITION: category = 4; break;
                    case WM_IME_COMPOSITION: category = 5; break;
                    default: break;
                }
                if (category) doubao_table::client::PublishCompositionState(category);
            }
            doubao_table::client::EnsureClientHook();
        }
    }
    return CallNextHookEx(nullptr, code, wparam, lparam);
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID reserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        doubao_table::client::SetSelfModule(module);
        DisableThreadLibraryCalls(module);
    } else if (reason == DLL_PROCESS_DETACH && reserved == nullptr) {
        doubao_table::client::UninstallClientHook();
    }
    return TRUE;
}
#endif
