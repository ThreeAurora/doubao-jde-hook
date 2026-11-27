$ErrorActionPreference = 'Stop'
$test = 'E:\CCSpace\projects\2026\09\豆包五笔词表逆向\doubao-hook-next\dist\x64-test'

Get-Process DoubaoTableLoader -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Stop-Process -Name ImeService -Force -ErrorAction SilentlyContinue

$service = $null
for ($i = 0; $i -lt 60; $i++) {
    Start-Sleep -Milliseconds 250
    $service = Get-Process ImeService -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($service) { break }
}
if (-not $service) { throw 'ImeService did not restart' }
Start-Sleep -Milliseconds 800

Start-Process -FilePath (Join-Path $test 'DoubaoTableLoader.exe') `
    -WorkingDirectory $test -WindowStyle Hidden | Out-Null
Start-Sleep -Seconds 2

"ImeService PID: $($service.Id)"
$log = Join-Path $test 'doubao-table-hook.log'
if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log -Tail 20 }
