param(
    [string]$CompilerDir = 'E:\mingw64\bin'
)

$ErrorActionPreference = 'Stop'
$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

$base = $PSScriptRoot
$out = Join-Path $base 'dist\x64-guarded'
$compiler = Join-Path $CompilerDir 'x86_64-w64-mingw32-g++.exe'
$windres = Join-Path $CompilerDir 'windres.exe'

foreach ($required in @($compiler, $windres)) {
    if (-not (Test-Path -LiteralPath $required)) {
        throw "Missing MinGW-w64 tool: $required"
    }
}

New-Item -ItemType Directory -Force -Path $out | Out-Null
Copy-Item -LiteralPath (Join-Path $base 'data\code_table.txt') -Destination (Join-Path $out 'code_table.txt') -Force
Copy-Item -LiteralPath (Join-Path $base 'data\aux1.tsv') -Destination (Join-Path $out 'aux1.tsv') -Force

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

    & $compiler -std=c++17 -Os -s -DUNICODE -D_UNICODE src/loader.cpp src/code_table.cpp `
        (Join-Path $out 'resources.o') -o (Join-Path $out 'DoubaoTableHook.exe') `
        -luser32 -lkernel32 -lshell32 -ladvapi32 -limm32 -static-libgcc -static-libstdc++ -mwindows
    if ($LASTEXITCODE -ne 0) {
        throw "EXE link failed: $LASTEXITCODE"
    }
}
finally {
    Pop-Location
}

Get-Item -LiteralPath (Join-Path $out 'DoubaoTableHook.dll'), (Join-Path $out 'DoubaoTableHook.exe') |
    Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize
