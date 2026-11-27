# 豆包简单鹤 v5.1 源码包

这是当前 `DoubaoTableHook.exe` 的可编译源码快照，供二次开发。压缩包只包含源码、必要数据、构建脚本和说明，不包含已编译 exe、日志、探针、缓存或临时文件。

**Linux 开发者先读 `LINUX_HANDOFF.md`。** 本工程原生目标是 Windows x64 的豆包 TSF/IME；Linux 上只能交叉编译 Windows 产物，或按交接文档另行实现 Linux 原生方案。Linux 运行时不能直接加载这份 Windows DLL/exe。

## 目录

- `src/`：loader、客户端 RPC hook、`ImeService` 候选 hook、码表与工具源码。
- `data/code_table.txt`：简单鹤码表。
- `data/aux1.tsv`：五码辅助码表。
- `data/stats.txt`：码表统计。
- `tools/`：码表分析、生成和查询脚本。
- `功能与使用说明.md`：现有功能说明。

## 构建

### Linux 交叉编译 Windows 产物

安装 MinGW-w64 后执行：

```bash
chmod +x build-linux.sh
./build-linux.sh
```

脚本只从 `PATH` 查找 `x86_64-w64-mingw32-g++` 和 `x86_64-w64-mingw32-windres`，不依赖任何 Windows 盘符或固定目录。

### Windows 本机编译

需要 Windows x64、PowerShell 7 和 MinGW-w64。在源码目录执行：

```powershell
pwsh -NoLogo -NoProfile -File .\build.ps1
```

默认从 `E:\mingw64\bin` 查找编译器；这只是 Windows 脚本默认值，Linux 不应使用。路径不同时加 `-CompilerDir 'D:\mingw64\bin'`。

产物在 `dist\x64-guarded\`：

- `DoubaoTableHook.exe`：单文件 loader，内嵌 DLL、码表和辅助码表。
- `DoubaoTableHook.dll`：独立诊断用 DLL，正常交付不需要单独复制。

Linux 上可用系统 g++ 运行音别名单元测试：

```bash
g++ -std=c++17 -O2 tools/test_code_table_alias.cpp -o /tmp/test_code_table_alias
/tmp/test_code_table_alias data/code_table.txt
```

## 主要修改入口

- `src/loader.cpp`：启动自守卫、低层按键跟踪、计划任务、托盘、原始码生命周期。
- `src/alias.h`：`xo→xq`、`qo→qx`、`cl→cs`、`zl→zs` 的音映射规则。
- `src/hook.cpp`：豆包客户端 RPC 导入 hook、`;`/`'` 与数字选择键转发。
- `src/service_hook.cpp`：`ImeService` 候选构建 hook、简单鹤候选插入、辅助码原生池过滤。
- `src/code_table.cpp`：码表加载、匹配和音别名合并。
- `src/control.h`：loader、客户端和服务端共享控制结构。
- `src/tray_resources.rc`：exe 内嵌资源。

1–3 码的 `;`/`'` 由 loader 直接提交简单鹤第 2/3 项，避免单码候选尚未构建时选中原生项；4 码及以上仍走豆包候选列表。音映射在低层按键层生效，因此开启“仅挂接单字”时，豆包原生候选仍按映射后的音生成。

## 已适配版本

- 豆包 `1.0.0.23`：旧版候选调用点。
- 豆包 `1.1.1.12`：新版候选汇聚点 `0x101274B`。

其他版本只有关键函数签名和 hook 点全部匹配时才会挂接；不匹配时会安全拒绝，不应强行改偏移。

## 调试注意

- 不要在同一个 `ImeService` 里混注多个不同构建的 DLL。先退出旧 loader，再重启 `ImeService`。
- 改完候选 hook 后，先验证进程存活和 hook 点字节，再验证候选显示、空格提交、`;`/`'` 二三选。
- `diag.flag` 放在 exe 同目录时会开启诊断日志；发布前应关闭。
- 开机任务路径必须指向最终交付的 exe，否则重启后仍会运行旧构建。
