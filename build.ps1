$ErrorActionPreference = 'Stop'
$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

$root = 'E:\CCSpace\projects\2026\09\豆包五笔词表逆向'
$base = Join-Path $root 'doubao-hook-next'
$srcDir = Join-Path $root 'src'
$out = Join-Path $base 'dist\x64-guarded'
$compiler = 'E:\mingw64\bin\x86_64-w64-mingw32-g++.exe'
$windres = 'E:\mingw64\bin\windres.exe'

New-Item -ItemType Directory -Force -Path $out | Out-Null
Copy-Item -LiteralPath (Join-Path $base 'dist\x64-selfheal\code_table.txt') -Destination (Join-Path $out 'code_table.txt') -Force
Copy-Item -LiteralPath (Join-Path $base 'dist\x64-selfheal\aux1.tsv') -Destination (Join-Path $out 'aux1.tsv') -Force

Push-Location -LiteralPath $srcDir
try {
    & $compiler -std=c++17 -Os -s -DUNICODE -D_UNICODE -shared `
        hook.cpp service_hook.cpp code_table.cpp unified_index.cpp shuangpin_decode.cpp `
        -o (Join-Path $out 'DoubaoTableHook.dll') -luser32 -lkernel32 -limm32 `
        -lole32 -luuid `
        -static-libgcc -static-libstdc++
    if ($LASTEXITCODE -ne 0) {
        throw "DLL compile failed: $LASTEXITCODE"
    }

    Push-Location -LiteralPath $root
    try {
        & $windres (Join-Path $srcDir 'tray_resources.rc') -o (Join-Path $out 'resources.o')
    }
    finally {
        Pop-Location
    }
    if ($LASTEXITCODE -ne 0) {
        throw "Resource compile failed: $LASTEXITCODE"
    }

    & $compiler -std=c++17 -Os -s -DUNICODE -D_UNICODE loader.cpp code_table.cpp `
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
