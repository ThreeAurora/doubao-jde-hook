$ErrorActionPreference = 'Stop'
$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

$root = $PSScriptRoot
$srcDir = Join-Path $root 'src'
$out = Join-Path $root 'dist\x64-guarded'
$compiler = if ($env:CXX) { $env:CXX } else { 'E:\mingw64\bin\x86_64-w64-mingw32-g++.exe' }
$windres = if ($env:WINDRES) { $env:WINDRES } else { 'E:\mingw64\bin\windres.exe' }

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

$buildDir = Join-Path $out ('.build.' + [Guid]::NewGuid().ToString('N'))
Push-Location -LiteralPath $srcDir
try {
    New-Item -ItemType Directory -Force -Path $buildDir | Out-Null
    foreach ($name in 'code_table.txt', 'aux1.tsv') {
        $table = Join-Path $root "data\$name"
        if (-not (Test-Path -LiteralPath $table -PathType Leaf)) {
            $table = Join-Path $root "dist\x64-selfheal\$name"
        }
        Copy-Item -LiteralPath $table -Destination (Join-Path $buildDir $name)
    }

    & $compiler -std=c++17 -Os -s -Wall -Wextra -DUNICODE -D_UNICODE -I. -shared `
        @dllSources `
        -o (Join-Path $buildDir 'DoubaoTableHook.dll') -luser32 -lkernel32 -limm32 `
        -lole32 -luuid `
        -static -static-libgcc -static-libstdc++
    if ($LASTEXITCODE -ne 0) {
        throw "DLL compile failed: $LASTEXITCODE"
    }

    Push-Location -LiteralPath $root
    try {
        & $windres -I $buildDir (Join-Path $srcDir 'tray_resources.rc') -o (Join-Path $buildDir 'resources.o')
    }
    finally {
        Pop-Location
    }
    if ($LASTEXITCODE -ne 0) {
        throw "Resource compile failed: $LASTEXITCODE"
    }

    & $compiler -std=c++17 -Os -s -Wall -Wextra -DUNICODE -D_UNICODE -I. @loaderSources `
        (Join-Path $buildDir 'resources.o') -o (Join-Path $buildDir 'DoubaoTableHook.exe') `
        -luser32 -lkernel32 -lshell32 -ladvapi32 -limm32 -static -static-libgcc -static-libstdc++ -mwindows
    if ($LASTEXITCODE -ne 0) {
        throw "EXE link failed: $LASTEXITCODE"
    }
    Move-Item -LiteralPath (Join-Path $buildDir 'DoubaoTableHook.exe') `
        -Destination (Join-Path $out 'DoubaoTableHook.exe') -Force
}
finally {
    Pop-Location
    if (Test-Path -LiteralPath $buildDir) {
        Remove-Item -LiteralPath $buildDir -Recurse -Force
    }
}

Get-Item -LiteralPath (Join-Path $out 'DoubaoTableHook.exe') |
    Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize
