# 豆包简单鹤（JDE）· 已停止维护

> [!IMPORTANT]
> **豆包简单鹤电脑版已停止维护。后续更新请前往 [豆码 Douma](https://github.com/ThreeAurora/douma)。**
>
> 豆码支持 Windows 和 Android，可以导入不同的码表、切换方案，管理个人词库。简单鹤音形是其中一个方案，也是首次使用时的默认方案。
>
> [下载豆码](https://github.com/ThreeAurora/douma/releases) · [查看兼容版本与安装指南](https://github.com/ThreeAurora/douma/blob/main/docs/guide.md#安装豆码) · [迁移词库](https://github.com/ThreeAurora/douma/blob/main/docs/guide.md#更换词库)

## 历史版本说明

把简单鹤（以及自定义码表）接进豆包输入法：**豆包自己的候选窗、整句、动态排序和联想全部保留，只把码表命中的词条按规则插到候选前面。**

> 可执行文件和 DLL 沿用内部代号 `DoubaoTableHook`，与「简单鹤（jde）」是同一套东西。

## 这是什么

豆包输入法自带一套很强的原生候选引擎，但它不原生支持自定义固定码表。这个项目在不修改豆包安装目录与配置、不联网的前提下，把码表管线嫁接到豆包候选构建路径上：

- **你按码表的码打，出来的首位候选是码表的；你按豆包的码打，出来的还是豆包原生候选，两者共存。**
- 支持单字、词、5 码辅助码、二三选、Tab 翻页、双拼别名映射、码表热重载，以及可选的**全拼简句模式**。

## 功能

### 候选与码表

- **简单鹤候选置顶**：从第 1 码开始参与，含单字、词和辅助码，固定排在豆包原生候选前面。
- **保留豆包原生候选**：不删豆包已有的词，原生部分仍按豆包逻辑动态排序、调频和上下文联想。
- **码表热重载（调试）**：单文件发布始终使用 EXE 内嵌码表；调试时修改释放目录中的码表可热重载，无需重启。
- **内置方案**：默认使用内置简单鹤方案；发布版不读取 EXE 同目录的 `code_table.txt`、`aux1.tsv` 或 `scheme.ini`，旧文件不会覆盖内嵌表。
- **① 替换规则**：只有四码、且不是 `ofyu` 时，首位 `①` 才用豆包首选替换；1～3 码和 `ofyu` 的 `①` 不动。豆包没候选时保留 `①`。
- **5 码辅助码**：只对「2 字词完整双拼 4 码 + 1 码辅助码」生效（如 `uiuic → 试试`），同时筛码表、可选 `unified.bin` 和豆包原生四码候选池。

### 全拼简句模式（双拼下使用豆包全拼简句）

- 在右键托盘菜单中勾选 **「全拼简句模式（豆包需切全拼）」**（或在 `scheme.ini` 中设置 `full_pinyin_bridge = true`），并把豆包输入法本身切换到 **全拼** 模式即可启用。
- 启用后，用户仍照常按**小鹤/简单鹤双拼**打字，候选窗上方仍显示原始双拼码，客户端按**确定的 raw 双拼语法优先级**实时翻译并同步到豆包全拼引擎：
  1. **5 码辅助码**（前 4 码为合法双拼 + 第 5 码辅助码，如 `uiuic`、`shuic`）→ 保持完整全拼展开以触发辅助码筛选；
  2. **完整合法双拼**（每 2 码均合法，如 `uiui → shishi`、`shui → sangshi`、`chui → cangshi`、`zhui → zangshi`、`bkxo → bingxiu`、`ksgeyihz → konggeyihou`）→ 展开为完整全拼，享受豆包全拼整句与云端联想；
  3. **简句首字母串**（存在非法双拼对或非辅助码奇数长串，如 `wjyglz → wjyglz`、`vyuma → zhyshma`、`nvuzmla → nzhshzmla`、`bzd → bzd`）→ 自动展开为声母串，直接调用豆包全拼原生与云端简句能力（如「我举一个例子」「这有什么啊」）。
- **语法约定**：全拼简句模式严格按 raw 双拼语法解析，不做 `zh/ch/sh` 字面全拼前缀猜测，避免误伤 `sh=sang / ch=cang / zh=zang` 开头的合法双拼词（如 `shui`、`shjq`）。
- 若不开启该开关（默认关闭），豆包保持**双拼**模式，行为与 v6.1 完全一致。

### 按键

- **二三选**：组码时 `;` 选第 2 个，`'` 选第 3 个；没有组码时按普通标点输入。
- **短码二三选直选**：1～3 码直接提交码表第 2/3 项；码表项不足时回退豆包原生选择。
- **Tab 翻页**：组码时按 Tab 翻页，等价豆包原生的 `=`。Tab、CapsLock、NumLock、ScrollLock、方向键不再清空组码。
- **大写不挂接**：Shift 或 CapsLock 产生的大写字母不参与码表匹配。
- **低级钩子延迟控制**：多步注入（短码直选、Shift 吐原文、Tab 翻页、旧版选词）已异步移至托盘消息循环；双拼模式下的单键别名改键为保序仍同步执行，第 5 码会立即发布，Service 有可用缓存时再用于辅助码筛选。

### 稳定性

- **候选不会突然消失**：在豆包客户端、微信、QQ 等 Chromium/Electron/TSF 窗口里，采用多重判断，无法确定时保留组码，绝不默认英文。
- **桥接会话与外部重置闭环**：全拼简句模式按 `pipe` 隔离会话（并延伸至 `HookGetComp` 显示回显）与 IPC `composition_generation`；窗口码流槽按 `(pid, hwnd)` 隔离，Client 在组合活动期间记录原始归属 `(pid, root HWND)`，鼠标选词、点空白取消或同窗口切输入框触发活动→非活动跃迁时定向发送外部重置，前台命中立即清码、后台命中静默清目标槽（不干扰前台、切回不残留旧码）；每次同步前读取豆包真实组合校准，空组合绝不补发退格，漂移或分歧时仅对活动组合通过私有缓冲 `VK_ESCAPE` 取消后重建，并带同线程重入守卫。
- **分阶段健康诊断**：持续异常会自动保留诊断快照，并记录最后可确认的阶段。
- **启动自守卫与精确版本校验**：启动时终止旧 loader、恢复被旧版本 DLL 污染的 `ImeService`、清理其他进程残留旧 DLL；通过精确版本 PE 身份与关键 hook 签名字节验证目标镜像，并将验证快照经共享内存回传给 Loader 做远程补丁健康检查（非支持版本一律安全拒绝挂接）。

## 托盘菜单

- **开机自启**：用最高权限计划任务，开启后登录自动运行，不会每次开机弹 UAC。
- **仅挂接单字**：过滤四码的码表多字词，保留单字与豆包首位候选。
- **全拼简句模式（豆包需切全拼）**：开关双拼→全拼简句桥接。
- **关闭挂接**：停止插入码表候选，豆包恢复原生候选，程序继续驻留托盘。
- **详细诊断（10分钟）**：仅开发者模式显示，临时开启详细追踪。
- **导出诊断快照**：仅开发者模式显示，将最近的内存记录和健康采样保存到当前会话目录。
- **打开日志目录**：仅开发者模式显示，打开本次运行的会话日志目录。
- **退出**：关闭挂接并重启 `ImeService`，彻底清掉服务端补丁。

挂接功能开关保存在注册表。诊断菜单和磁盘日志默认关闭，统一由开发者模式开关控制：在 `HKCU\Software\DoubaoTableHook` 下新建 DWORD `DeveloperMode=1`，重启程序后生效；删除该值或设为 `0` 即恢复发布默认。

## 诊断日志

发布默认不创建日志目录、不写日志。只有开启 `DeveloperMode=1` 后，Loader 才会将常驻事件写入 `%LOCALAPPDATA%\DoubaoTableHook\Logs\<UTC>-<session_id>\events.log`。需要时回退到 EXE 同目录下的 `Logs\`。启用详细诊断后，同一目录会出现 `trace.log`。在 EXE 同目录增删 `diag.flag` 也可切换追踪，托盘设置优先。

遇到丢挂接时，从托盘选择 **导出诊断快照**，再用 **打开日志目录** 查找带 `complete` 标记的 `snapshot-…`。其中 `manifest.txt` 记录观测覆盖范围和日志丢失计数，`timeline.log` 按 QPC 排列各进程事件，`health.log` 记录健康采样和判定。常驻飞行记录器最多保留 8192 条事件。日志根目录的配额为 128 MiB。

日志记录组码长度、候选计数、窗口临时标识、原因码和错误码。输入明文、候选文字、窗口标题和 RPC 管道名均不会写入日志。

## 双拼别名映射

默认简单鹤方案内置 4 组只增不替的别名映射（可在 `scheme.ini` 自定义）：

| 原码 | 映射到 |
|---|---|
| `xo` | `xq` |
| `qo` | `qx` |
| `cl` | `cs` |
| `zl` | `zs` |

映射检查位置：2 码（音节级，声母键 + 韵母键）起生效，按两键一组从 1–2 开始；4/5 码看 1–2、3–4；6/7 码看 1–2、3–4、5–6；8 码看 1–2、3–4、5–6、7–8；超过 8 码不映射。别名支路不会带入简词简码（例如不会把 `不可小觑` 作为 `bkxo` 的新增结果）。

## 兼容性

- Windows x64。
- **仅支持精确匹配的豆包版本**：`v1.1.1.12` 与 `v1.0.0.23`（校验 x64 PE 时间戳、`SizeOfImage` 及关键 hook 签名字节）。
- 其他任何未验证的豆包版本**一律安全拒绝挂接**，不沿用旧版结构体偏移、不根据部分指令签名盲写内存。
- 客户端侧同样校验 `tsf-oime-core.dll` 对 `doubaoime-rpc-new.dll` 的 4 个导入接口完整存在。
- 不修改豆包安装目录与配置，不联网。

## 目录结构

```text
doubao-jde-hook/
├── build.sh                     # Zig 交叉编译线（跑本机单测 + 打包 Win x64 EXE）
├── build.ps1                    # Windows MinGW 单文件打包线（内嵌 DLL/码表/辅助码表）
├── data/                        # 两条构建线共用的码表与辅助码表
├── src/
│   ├── common/                  # UTF-8 工具、Win32 转换、统一日志
│   ├── core/                    # 纯标准 C++17 核心（零 Win32 依赖，可跨平台单测）
│   │   ├── scheme.*             # 声明式方案配置与 scheme.ini 解析
│   │   ├── alias_rule.*         # 成对别名映射与派生引擎
│   │   ├── code_table.*         # 文本码表加载、匹配与热重载
│   │   ├── aux_table.*          # 辅助码表（aux1.tsv）与热重载
│   │   ├── unified_index.*      # 可选 DBIX v1 二进制索引
│   │   ├── shuangpin.*          # 小鹤/简单鹤双拼解码与全拼简句分流
│   │   ├── bridge_session.*     # 桥接组合校准状态机
│   │   ├── raw_buffer.*         # 窗口码流缓冲与外部组合重置状态机
│   │   ├── reset_queue.h        # 命名互斥保护的外部重置队列（含同目标合并与遗弃恢复）
│   │   ├── diag_*               # 诊断事件、固定槽池、格式化和健康判定
│   │   └── pipeline.*           # 候选翻译与过滤管线
│   ├── ipc/control_block.h      # 共享内存控制块（v9，含数据目录、业务状态和诊断传输槽池）
│   ├── target/                  # 豆包版本 Profile 表、补丁校验与 x64 Trampoline 重定位
│   ├── service/                 # ImeService.exe 服务端 Hook
│   ├── client/                  # 前台进程 DLL（TSF 组码探测、GetComp 回显、全拼桥接）
│   ├── loader/                  # 主控 EXE（提权、资源释放、注入守护、键盘状态机、托盘、配置）
│   │   ├── diag_collector.*     # 独立消息泵监测、内存记录和快照冻结
│   │   └── diag_writer.*        # 日志轮转、配额和快照落盘
│   └── tray_resources.rc        # 两条构建线共用的单文件资源脚本
└── tests/
    └── core_tests.cpp           # 纯 C++ 核心单元测试
```

## 构建（双线并行）

`build.sh`、`build.ps1` 和 GitHub Actions 都产出 Windows x64 单文件 `DoubaoTableHook.exe`，内嵌 `DoubaoTableHook.dll`、`data/code_table.txt`、`data/aux1.tsv`、图标和 UAC 清单。在装有受支持豆包输入法的 Windows 上，只需双击 EXE。Loader 会将内嵌 DLL 和两张码表释放到 `%LOCALAPPDATA%\DoubaoTableHook\<tag>\`。

单文件发布版始终使用 EXE 内嵌的 `code_table.txt` 和 `aux1.tsv`，Loader 会把它们释放到 `%LOCALAPPDATA%\DoubaoTableHook\<tag>\` 后加载。所有构建都必须内嵌资源 101/102/104；缺少任何一个都视为构建错误，不会回退去读 EXE 同目录的旧 `code_table.txt`、`aux1.tsv` 或 `scheme.ini`。

### 方式 1：Zig 跨平台构建（Linux / Windows 均可，推荐开发与测试）

需要安装 Zig（如 `0.17.0`）：

```bash
./build.sh
```

脚本先编译并运行本机核心单元测试，再交叉编译生成 `dist/x64/DoubaoTableHook.exe`。

### 方式 2：Windows MinGW 单文件打包

```powershell
pwsh -NoProfile -File build.ps1
```

需要 MinGW-w64（可用 `CXX` 和 `WINDRES` 指定工具）。脚本优先使用仓库 `data/` 下的码表，缺失时从 `dist/x64-selfheal/` 读取对应文件，生成 `dist/x64-guarded/DoubaoTableHook.exe`。

### GitHub Actions 自动构建与发布

推送到 `main`、向 `main` 提交 PR 或在 Actions 中手动触发，会使用 Zig `0.17.0` 运行核心单测、构建并校验独立版 `DoubaoTableHook.exe`，同时自动下载并校验对应版本的官方豆包输入法安装包（当前为 `v1.1.1.12`），原位嵌入 `DoubaoTableHook.exe` 生成一体化整合安装包 `DoubaoIME_JDE_Installer_1.1.1.12.exe`。构建成功后，可从该次运行的 `DoubaoTableHook-windows-x64` artifact 下载 `DoubaoTableHook.exe`、`DoubaoIME_JDE_Installer_1.1.1.12.exe` 和 `SHA256SUMS.txt`。推送 `v*` 标签时，流水线也会将这三个文件附到对应的 GitHub Release。

本地执行 `./build.sh dist/x64` 后，可用 Python 3 校验独立版 GUI EXE，并（若本地已有对应版本原版安装包）原位打包整合安装包：

```bash
python3 .github/scripts/verify_exe.py dist/x64/DoubaoTableHook.exe
python3 .github/scripts/embed_installer.py \
  --base DoubaoIME_Installer_1.1.1.12_release.exe \
  --hook dist/x64/DoubaoTableHook.exe \
  --output dist/x64/DoubaoIME_JDE_Installer_1.1.1.12.exe
```

整合安装包保留原版 Inno Setup 6.7.0 界面与安装流程，安装完成后自动释放并启动 `{app}\DoubaoTableHook.exe --autostart`（建立最高权限开机自启计划任务），卸载豆包输入法时自动执行 `--uninstall` 优雅退出托盘并清理计划任务。

## 已知边界

- 默认**豆包双拼模式**下无法直接拿到豆包全拼云端简句；如需使用简句，请开启托盘的 **「全拼简句模式」** 并将豆包切至全拼。
- 全拼简句模式下，对于碰巧每两码都合法的偶数简句（如 `wjdy` 既是 `wan'dun` 也可能是简句），目前按确定优先级归类为完整双拼。
- DLL 发生变更时，需要重启一次 `ImeService` 才会加载新副本（通过托盘「退出」会自动完成）。
