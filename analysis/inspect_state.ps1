$ErrorActionPreference = "SilentlyContinue"
"== 进程 =="
Get-Process | Where-Object { $_.ProcessName -match "Doubao|ImeService|DoubaoTable" } | Select-Object Id,ProcessName,StartTime,Path | Format-Table -AutoSize
"== 模块 =="
Get-Process | Where-Object { $_.ProcessName -match "Doubao|ImeService" } | ForEach-Object {
  $p = $_
  $mods = $p.Modules | Where-Object { $_.ModuleName -match "Doubao|Hook" }
  if ($mods) { foreach ($m in $mods) { "PID {0} {1}: {2}" -f $p.Id, $p.ProcessName, $m.FileName } }
}
"== 开机任务 =="
Get-ScheduledTask | Where-Object { $_.TaskName -match "Doubao|Nailong|简单鹤" } | Select-Object TaskName,State | Format-Table -AutoSize
Get-ScheduledTask | Where-Object { $_.TaskName -match "Doubao|Nailong|简单鹤" } | ForEach-Object {
  $i = $_ | Get-ScheduledTaskInfo
  "Task={0} LastRun={1} Result={2} NextRun={3}" -f $_.TaskName, $i.LastRunTime, $i.LastTaskResult, $i.NextRunTime
  $a = $_.Actions | Select-Object -First 1
  "  Action: {0} {1}" -f $a.Execute, $a.Arguments
  "  RunLevel: {0}" -f $_.Principal.RunLevel
}
