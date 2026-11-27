$ErrorActionPreference = 'Stop'
$user = 'E:\doubao-ime-hook\dist'

Get-Process DoubaoTableLoader -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Stop-Process -Name ImeService -Force -ErrorAction SilentlyContinue

for ($i = 0; $i -lt 60; $i++) {
    Start-Sleep -Milliseconds 250
    if (Get-Process ImeService -ErrorAction SilentlyContinue) { break }
}
Start-Sleep -Milliseconds 800

Start-Process -FilePath (Join-Path $user 'x64\DoubaoTableLoader.exe') `
    -WorkingDirectory (Join-Path $user 'x64') -WindowStyle Hidden | Out-Null
Start-Process -FilePath (Join-Path $user 'x86\DoubaoTableLoader.exe') `
    -WorkingDirectory (Join-Path $user 'x86') -WindowStyle Hidden | Out-Null
Start-Sleep -Seconds 2

Get-Process DoubaoTableLoader -ErrorAction SilentlyContinue |
    Select-Object Id, ProcessName, Path
