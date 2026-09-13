# 一键回滚：恢复原版五笔词库包（如新包测试异常）
Stop-Process -Name ImeService -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 800
Copy-Item 'E:\CCSpace\projects\2026\09\豆包五笔词表逆向\backup\642794bb90df.orig' `
          'C:\Program Files\DoubaoIME\files\data\dict\642794bb90df' -Force
Write-Host "已恢复原版五笔词库包，ImeWatchdog 会自动重启引擎。"
