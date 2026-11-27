$ErrorActionPreference = "Stop"
Add-Type -Namespace Win32 -Name U2 -MemberDefinition @"
[DllImport("user32.dll")] public static extern System.IntPtr GetForegroundWindow();
[DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(System.IntPtr hWnd, System.Text.StringBuilder text, int count);
[DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassName(System.IntPtr hWnd, System.Text.StringBuilder text, int count);
[DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(System.IntPtr hWnd, out uint pid);
[DllImport("user32.dll")] public static extern bool IsWindowVisible(System.IntPtr hWnd);
"@
$h = [Win32.U2]::GetForegroundWindow()
$sb = New-Object System.Text.StringBuilder 512
[void][Win32.U2]::GetWindowText($h, $sb, 512)
$cb = New-Object System.Text.StringBuilder 256
[void][Win32.U2]::GetClassName($h, $cb, 256)
[uint32]$procId = 0
[void][Win32.U2]::GetWindowThreadProcessId($h, [ref]$procId)
$p = Get-Process -Id $procId -ErrorAction SilentlyContinue
"foreground=0x{0:X} visible={1} class={2} title={3} pid={4} name={5}" -f [Int64]$h, [Win32.U2]::IsWindowVisible($h), $cb.ToString(), $sb.ToString(), $procId, $(if ($p) { $p.ProcessName } else { "?" })
Get-Process | Where-Object { $_.MainWindowTitle } | Select-Object Id,ProcessName,MainWindowTitle | Format-Table -AutoSize
