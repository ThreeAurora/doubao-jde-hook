#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="$root/dist/x64-guarded"
cxx="${CXX:-x86_64-w64-mingw32-g++}"
windres="${WINDRES:-x86_64-w64-mingw32-windres}"

if ! command -v "$cxx" >/dev/null 2>&1; then
    echo "Missing MinGW-w64 compiler: $cxx" >&2
    echo "Debian/Ubuntu: sudo apt install g++-mingw-w64-x86-64-posix" >&2
    exit 1
fi
if ! command -v "$windres" >/dev/null 2>&1; then
    echo "Missing MinGW-w64 resource compiler: $windres" >&2
    echo "Debian/Ubuntu: sudo apt install binutils-mingw-w64-x86-64" >&2
    exit 1
fi

mkdir -p "$out"
cp "$root/data/code_table.txt" "$out/code_table.txt"
cp "$root/data/aux1.tsv" "$out/aux1.tsv"

cd "$root"
"$cxx" -std=c++17 -Os -s -DUNICODE -D_UNICODE -shared \
    src/hook.cpp src/service_hook.cpp src/code_table.cpp src/unified_index.cpp src/shuangpin_decode.cpp \
    -o "$out/DoubaoTableHook.dll" -luser32 -lkernel32 \
    -static-libgcc -static-libstdc++

"$windres" src/tray_resources.rc -o "$out/resources.o"

"$cxx" -std=c++17 -Os -s -DUNICODE -D_UNICODE src/loader.cpp src/code_table.cpp \
    "$out/resources.o" -o "$out/DoubaoTableHook.exe" \
    -luser32 -lkernel32 -lshell32 -ladvapi32 -limm32 \
    -static-libgcc -static-libstdc++ -mwindows

ls -lh "$out/DoubaoTableHook.dll" "$out/DoubaoTableHook.exe"
