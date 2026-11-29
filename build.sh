#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
OUT_DIR="${1:-dist/x64}"
ZIG_BIN="${ZIG:-$(command -v zig || true)}"

if [[ -z "$ZIG_BIN" ]]; then
    echo "error: zig not found in PATH (set ZIG=/path/to/zig)" >&2
    exit 1
fi

CORE_SRCS=(
    src/core/scheme.cpp
    src/core/alias_rule.cpp
    src/core/code_table.cpp
    src/core/aux_table.cpp
    src/core/unified_index.cpp
    src/core/pipeline.cpp
    src/core/shuangpin.cpp
    src/core/bridge_session.cpp
    src/core/raw_buffer.cpp
)

DLL_SRCS=(
    "${CORE_SRCS[@]}"
    src/common/log.cpp
    src/target/doubao_profile.cpp
    src/target/trampoline.cpp
    src/service/service_hook.cpp
    src/client/client_hook.cpp
    src/client/dll_main.cpp
)

DIAG_CORE_SRCS=(
    src/core/diag_format.cpp
    src/core/diag_health.cpp
)

LOADER_SRCS=(
    "${DIAG_CORE_SRCS[@]}"
    src/common/log.cpp
    src/core/scheme.cpp
    src/core/alias_rule.cpp
    src/core/code_table.cpp
    src/core/raw_buffer.cpp
    src/core/key_state.cpp
    src/target/doubao_profile.cpp
    src/loader/diag_collector.cpp
    src/loader/diag_writer.cpp
    src/loader/settings.cpp
    src/loader/payload.cpp
    src/loader/injector.cpp
    src/loader/keyboard.cpp
    src/loader/tray.cpp
    src/loader/main.cpp
)

mkdir -p "$OUT_DIR"
BUILD_DIR="$(mktemp -d "$OUT_DIR/.build.XXXXXX")"
trap 'rm -rf -- "$BUILD_DIR"' EXIT

echo "==> Running host core unit tests"
TEST_BIN="$BUILD_DIR/core_tests"
"$ZIG_BIN" c++ -std=c++17 -O2 -Wall -Wextra -Werror -pthread -Isrc \
    "${CORE_SRCS[@]}" "${DIAG_CORE_SRCS[@]}" src/core/key_state.cpp tests/core_tests.cpp -o "$TEST_BIN"
"$TEST_BIN"

echo "==> Building Windows x64 DoubaoTableHook.dll via zig c++"
"$ZIG_BIN" c++ -target x86_64-windows-gnu -std=c++17 -Os -s -Wall -Wextra \
    -DUNICODE -D_UNICODE -Isrc -shared \
    "${DLL_SRCS[@]}" \
    -o "$BUILD_DIR/DoubaoTableHook.dll" \
    -luser32 -lkernel32 -limm32 -lole32 -luuid

echo "==> Compiling loader resources"
RES_OBJ="$BUILD_DIR/loader_payload.res"
cp src/loader_payload.rc "$BUILD_DIR/"
"$ZIG_BIN" rc -i src -- "$BUILD_DIR/loader_payload.rc" "$RES_OBJ"

echo "==> Building Windows x64 DoubaoTableHook.exe via zig c++"
"$ZIG_BIN" c++ -target x86_64-windows-gnu -std=c++17 -Os -s -Wall -Wextra \
    -DUNICODE -D_UNICODE -Isrc \
    "${LOADER_SRCS[@]}" "$RES_OBJ" \
    -o "$BUILD_DIR/DoubaoTableHook.exe" \
    -Wl,--subsystem,windows -luser32 -lkernel32 -lshell32 -ladvapi32 -limm32

mv -f -- "$BUILD_DIR/DoubaoTableHook.exe" "$OUT_DIR/"
# Remove the DLL and its import library left by older Zig builds.
rm -f -- "$OUT_DIR/DoubaoTableHook.dll" "$OUT_DIR/scheme.lib"

echo "==> Build outputs in $OUT_DIR:"
ls -lh "$OUT_DIR/DoubaoTableHook.exe"
