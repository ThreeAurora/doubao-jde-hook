$ErrorActionPreference = "Stop"
Add-Type -Namespace Win32 -Name U -MemberDefinition @"
[DllImport("user32.dll")] public static extern System.IntPtr GetForegroundWindow();
[DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(System.IntPtr hWnd, System.Text.StringBuilder text, int count);
"@
$h = [Win32.U]::GetForegroundWindow()
$sb = New-Object System.Text.StringBuilder 512
[void][Win32.U]::GetWindowText($h, $sb, 512)
"foreground=0x{0:X} title={1}" -f [Int64]$h, $sb.ToString()
"session={0}" -f (Get-Process -Id $PID).SessionId
Get-Process -Name ImeService | Select-Object Id,SessionId,StartTime,Path | Format-Table -AutoSize
