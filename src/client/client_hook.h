#pragma once

#ifdef _WIN32
#include "core/diag_event.h"

#include <windows.h>

namespace doubao_table::client {

void SetSelfModule(HMODULE module);
HMODULE SelfModule();

// Publish whether the focused TSF/IMM context currently has an active composition.
void PublishCompositionState(core::ClientMessageClass message_class);
// 上屏捕获：WM_IME_COMPOSITION 携带 GCS_RESULTSTR 时把提交文本写进诊断。
// 钩子只改候选、不参与提交，没有这个埋点就完全看不到"最后上屏了什么字"。
void PublishCommitText(void* window);

// Install / uninstall IAT hooks on tsf-oime-core.dll -> doubaoime-rpc-new.dll.
void EnsureClientHook();
void UninstallClientHook();

}  // namespace doubao_table::client
#endif
