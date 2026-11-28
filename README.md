# 豆包简单鹤（jde）

把简单鹤码表接进豆包输入法：豆包自己的候选窗、整句、联想全部保留，只把简单鹤的固定词条插到候选前面。

> 可执行文件和 DLL 沿用内部代号 `DoubaoTableHook`，与「简单鹤（jde）」是同一套东西。

## 它是怎么工作的

分两个进程、三层：

- **装载器** `DoubaoTableHook.exe` —— 常驻进程，负责把 DLL 注入豆包输入法服务（`ImeService.exe`），并维护共享内存与托盘状态。
- **服务端侧** `service_hook.cpp` —— 挂在服务进程的候选构建函数入口，把当前码拿去查简单鹤码表，命中的词条按序号插进候选列表最前面。
- **客户端侧** `hook.cpp` —— 在输入焦点所在的进程里跟踪按键、做码表裁决与上屏处理。

码表是纯文本 `code_table.txt`（197,164 条），随构建一起释放到本地目录，并按 DLL 内容哈希分目录，换版本不会互相干扰。

## 目录

- `doubao-hook-next/src/` —— 全部源码（装载器、两层 hook、码表与配置）
- `analysis/build_guarded.ps1` —— 构建脚本（必须用 PowerShell 7 运行）
- `doubao-hook-next/dist/x64-guarded/` —— 构建产物
- `analysis/` —— 构建期的校验与分析工具
- `release/` —— 历史分发包
- 根目录其它 `*.md` —— 各阶段的交接记录与结论，保留原样作为过程档案

## 构建

```
pwsh -NoProfile -File analysis/build_guarded.ps1
```

产物在 `doubao-hook-next/dist/x64-guarded/DoubaoTableHook.exe`，放到任意目录运行即可。DLL 有改动时需要重启一次 `ImeService`，新副本才会被加载。

## 版本

当前 **v6.1**，变更见 Releases。

## 已知边界

- 双拼方案下没有全拼那套「首字母串出整句」的能力：这类候选由豆包云端生成，本地拿不到。
- 4 码起补简拼的分层方案已回退，前三码行为保持原样。
