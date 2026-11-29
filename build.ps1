$ErrorActionPreference = 'Stop'
$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

$root = $PSScriptRoot
$srcDir = Join-Path $root 'src'
$out = Join-Path $root 'dist\x64-guarded'
$compiler = if ($env:CXX) { $env:CXX } else { 'E:\mingw64\bin\x86_64-w64-mingw32-g++.exe' }
$windres = if ($env:WINDRES) { $env:WINDRES } else { 'E:\mingw64\bin\windres.exe' }

New-Item -ItemType Directory -Force -Path $out | Out-Null
Copy-Item -LiteralPath (Join-Path $root 'dist\x64-selfheal\code_table.txt') -Destination (Join-Path $out 'code_table.txt') -Force
Copy-Item -LiteralPath (Join-Path $root 'dist\x64-selfheal\aux1.tsv') -Destination (Join-Path $out 'aux1.tsv') -Force

$dllSources = @(
    'common/log.cpp',
    'core/scheme.cpp',
    'core/alias_rule.cpp',
    'core/code_table.cpp',
    'core/aux_table.cpp',
    'core/unified_index.cpp',
    'core/pipeline.cpp',
    'core/shuangpin.cpp',
    'core/bridge_session.cpp',
    'core/raw_buffer.cpp',
    'target/doubao_profile.cpp',
    'target/trampoline.cpp',
    'service/service_hook.cpp',
    'client/client_hook.cpp',
    'client/dll_main.cpp'
)

$loaderSources = @(
    'common/log.cpp',
    'core/scheme.cpp',
    'core/alias_rule.cpp',
    'core/code_table.cpp',
    'core/raw_buffer.cpp',
    'core/key_state.cpp',
    'target/doubao_profile.cpp',
    'core/diag_format.cpp',
    'core/diag_health.cpp',
    'loader/diag_collector.cpp',
    'loader/diag_writer.cpp',
    'loader/settings.cpp',
    'loader/payload.cpp',
    'loader/injector.cpp',
    'loader/keyboard.cpp',
    'loader/tray.cpp',
    'loader/main.cpp'
)

Push-Location -LiteralPath $srcDir
try {
    & $compiler -std=c++17 -Os -s -Wall -Wextra -DUNICODE -D_UNICODE -I. -shared `
        @dllSources `
        -o (Join-Path $out 'DoubaoTableHook.dll') -luser32 -lkernel32 -limm32 `
        -lole32 -luuid `
        -static -static-libgcc -static-libstdc++
    if ($LASTEXITCODE -ne 0) {
        throw "DLL compile failed: $LASTEXITCODE"
    }

    Push-Location -LiteralPath $root
    try {
        & $windres -I $out (Join-Path $srcDir 'tray_resources.rc') -o (Join-Path $out 'resources.o')
    }
    finally {
        Pop-Location
    }
    if ($LASTEXITCODE -ne 0) {
        throw "Resource compile failed: $LASTEXITCODE"
    }

    & $compiler -std=c++17 -Os -s -Wall -Wextra -DUNICODE -D_UNICODE -I. @loaderSources `
        (Join-Path $out 'resources.o') -o (Join-Path $out 'DoubaoTableHook.exe') `
        -luser32 -lkernel32 -lshell32 -ladvapi32 -limm32 -static -static-libgcc -static-libstdc++ -mwindows
    if ($LASTEXITCODE -ne 0) {
        throw "EXE link failed: $LASTEXITCODE"
    }
}
finally {
    Pop-Location
}

Get-Item -LiteralPath (Join-Path $out 'DoubaoTableHook.dll'), (Join-Path $out 'DoubaoTableHook.exe') |
    Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize
