# 临时诊断抓取：把 events.log / events.1.log 里除高频噪声外的所有事件
# 持续汇到一个文件，避免 4MB 轮转把"掉挂接那一瞬间"的证据冲掉。
# 用完直接结束进程即可，不常驻、不开机自启。
$ErrorActionPreference = "SilentlyContinue"

$root   = "C:\Users\Administrator\AppData\Local\DoubaoTableHook\Logs"
$outDir = "E:\CCSpace\projects\2026\09\豆包五笔词表逆向\诊断抓取"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$out = Join-Path $outDir ("capture_" + (Get-Date -Format "yyyyMMdd_HHmmss") + ".log")

# 高频噪声：每次刷新/每次采样都会写，对定位掉挂接没有信息量
$skip = 'event=(pump_tick|health_sample|watch_tick|raw_change|cache_wait|ipc_view_result|ipc_read_result|reset_drain|reset_push|diag_coverage) '

$seen = @{}
while ($true) {
    $sess = Get-ChildItem $root -Directory | Sort-Object Name -Descending | Select-Object -First 1
    if ($sess) {
        foreach ($name in @("events.log", "events.1.log")) {
            $p = Join-Path $sess.FullName $name
            if (Test-Path -LiteralPath $p) {
                Get-Content -LiteralPath $p -Tail 1500 |
                    Where-Object { $_ -match "event=" -and $_ -notmatch $skip } |
                    ForEach-Object {
                        $k = if ($_.Length -gt 80) { $_.Substring(0, 80) } else { $_ }
                        if (-not $seen.ContainsKey($k)) {
                            $seen[$k] = 1
                            Add-Content -LiteralPath $out -Value $_ -Encoding utf8
                        }
                    }
            }
        }
    }
    if ($seen.Count -gt 120000) { $seen = @{} }
    Start-Sleep -Seconds 15
}
