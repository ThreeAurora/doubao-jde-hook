$ErrorActionPreference = 'Stop'
$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

$base = 'E:\CCSpace\projects\2026\09\豆包五笔词表逆向\doubao-hook-next'
$out = Join-Path $base 'dist\x64-selfheal'
$compiler = 'E:\mingw64\bin\x86_64-w64-mingw32-g++.exe'
$windres = 'E:\mingw64\bin\windres.exe'

New-Item -ItemType Directory -Force -Path $out | Out-Null
Push-Location -LiteralPath $base
try {
    & $compiler -std=c++17 -Os -s -DUNICODE -D_UNICODE -shared `
        src/hook.cpp src/service_hook.cpp src/code_table.cpp src/unified_index.cpp src/shuangpin_decode.cpp `
        -o (Join-Path $out 'DoubaoTableHook.dll') -luser32 -lkernel32 `
        -static-libgcc -static-libstdc++
    if ($LASTEXITCODE -ne 0) {
        throw "DLL compile failed: $LASTEXITCODE"
    }

    & $windres src/tray_resources.rc -o (Join-Path $out 'resources.o')
    if ($LASTEXITCODE -ne 0) {
        throw "Resource compile failed: $LASTEXITCODE"
    }

    & $compiler -std=c++17 -Os -s -DUNICODE -D_UNICODE src/loader.cpp `
        (Join-Path $out 'resources.o') -o (Join-Path $out 'DoubaoTableHook.exe') `
        -luser32 -lkernel32 -lshell32 -ladvapi32 -static-libgcc -static-libstdc++ -mwindows
    if ($LASTEXITCODE -ne 0) {
        throw "EXE link failed: $LASTEXITCODE"
    }
}
finally {
    Pop-Location
}

Get-Item -LiteralPath (Join-Path $out 'DoubaoTableHook.dll'), (Join-Path $out 'DoubaoTableHook.exe') |
    Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize
