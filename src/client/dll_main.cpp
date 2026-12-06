#include "client/client_hook.h"
#include "service/service_hook.h"

#ifdef _WIN32
#include <windows.h>

#ifdef _WIN64
extern "C" __declspec(dllexport) DWORD WINAPI DoubaoTableInitialize() {
    return doubao_table::service::EnsureServiceHook(doubao_table::client::SelfModule());
}
#endif

namespace {

using doubao_table::core::ClientMessageClass;

ClientMessageClass ClassifyClientMessage(UINT message) {
    switch (message) {
        case WM_KEYDOWN:
        case WM_KEYUP:
        case WM_CHAR:
            return ClientMessageClass::Key;
        case WM_SETFOCUS:
        case WM_KILLFOCUS:
            return ClientMessageClass::Focus;
        case WM_IME_STARTCOMPOSITION:
            return ClientMessageClass::ImeStartComposition;
        case WM_IME_ENDCOMPOSITION:
            return ClientMessageClass::ImeEndComposition;
        case WM_IME_COMPOSITION:
            return ClientMessageClass::ImeComposition;
        default:
            return ClientMessageClass::None;
    }
}

void HandleClientHookMessage(WPARAM wparam, LPARAM lparam) {
    if (const auto* message = reinterpret_cast<const MSG*>(lparam);
        message && wparam == PM_REMOVE) {
        const auto category = ClassifyClientMessage(message->message);
        if (category != ClientMessageClass::None) {
            doubao_table::client::PublishCompositionState(category);
        }
        if (message->message == WM_IME_COMPOSITION && (message->lParam & GCS_RESULTSTR) != 0) {
            doubao_table::client::PublishCommitText(message->hwnd);
        }
    }
    doubao_table::client::EnsureClientHook();
}

}  // namespace

extern "C" __declspec(dllexport) LRESULT CALLBACK DoubaoTableHookProc(int code, WPARAM wparam,
                                                                      LPARAM lparam) {
    if (code >= 0) {
#ifdef _WIN64
        if (doubao_table::service::IsImeServiceProcess()) {
            doubao_table::service::EnsureServiceHook(doubao_table::client::SelfModule());
        } else {
            HandleClientHookMessage(wparam, lparam);
        }
#else
        HandleClientHookMessage(wparam, lparam);
#endif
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
