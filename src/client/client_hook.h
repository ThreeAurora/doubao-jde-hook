#pragma once

#ifdef _WIN32
#include "core/diag_event.h"

#include <windows.h>

namespace doubao_table::client {

void SetSelfModule(HMODULE module);
HMODULE SelfModule();

// Publish whether the focused TSF/IMM context currently has an active composition.
void PublishCompositionState(core::ClientMessageClass message_class);

// Install / uninstall IAT hooks on tsf-oime-core.dll -> doubaoime-rpc-new.dll.
void EnsureClientHook();
void UninstallClientHook();

}  // namespace doubao_table::client
#endif
