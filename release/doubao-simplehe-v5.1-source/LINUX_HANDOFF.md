# 豆包简单鹤 v5.1 源码交接：Linux 开发者必读

## 1. 先明确目标

这份源码的原生运行目标是 **Windows x64 的豆包输入法 TSF/IME 管线**。主产物 `DoubaoTableHook.exe` 是 Windows PE，注入对象是 `ImeService.exe`，客户端 hook 依赖 Windows RPC DLL 导入表、TSF 窗口和 `WH_KEYBOARD_LL`。

Linux 上有两条完全不同的路：

1. **交叉编译 Windows 版本**：在 Linux 用 MinGW-w64 生成 Windows exe/dll，最后仍需拿到 Windows 真机或虚拟机运行、调试和验收。
2. **开发 Linux 原生豆包简单鹤**：这份代码只能作为架构、词表、匹配规则和回归用例参考，不能直接编译成 Linux 输入法。需要先确认豆包 Linux 版是否存在、使用 IBus/Fcitx5/其他框架、候选列表在哪里生成、能否插入外部候选。

Wine 不能替代 Windows TSF/IME 真机验收。不要在 Wine 里得出“输入法已修好”的结论。

## 2. 当前源码包含什么

- `src/loader.cpp`：Windows loader、托盘、开机任务、低层键盘跟踪、启动自守卫、共享控制区。
- `src/hook.cpp`：宿主进程里的豆包 RPC 导入 hook，主要处理 `;`/`'` 与数字选择键转发。
- `src/service_hook.cpp`：注入 `ImeService.exe` 后的候选构建 hook、简单鹤候选构造与插入、五码辅助码原生池过滤。
- `src/code_table.cpp`：简单鹤码表加载、匹配、音别名合并。
- `src/control.h`：loader、客户端、服务端之间的共享内存结构。
- `src/shuangpin_decode.*`：双拼解码，主要供旧客户端翻译路径使用。
- `src/unified_index.*`：旧的全拼索引读取代码；当前单文件运行时未打包 `unified.bin`。
- `data/code_table.txt`：简单鹤码表，制表符分隔，格式为“码 文本 可选权重”。
- `data/aux1.tsv`：五码辅助码表。
- `tools/`：码表分析、生成、查询脚本；不含生成好的大型索引和二进制。

压缩包刻意不包含 exe、dll、日志、探针、缓存、`__pycache__`、AppData payload 或临时文件。

## 3. Windows 运行架构

当前正常链路如下：

1. loader 创建命名互斥体和共享内存：
   - `Local\DoubaoTableHook.Loader`
   - `Local\DoubaoTableHook.Control`
2. loader 用 `WH_KEYBOARD_LL` 按前台窗口跟踪原始双拼码，并发布到共享内存。
3. loader 把当前 DLL 释放到 `%LOCALAPPDATA%\DoubaoTableHook\<id>\`，远程加载进 `ImeService.exe`。
4. 服务端在豆包候选汇聚点调用 `PrependEngine`，按共享内存里的原始码查简单鹤，并把候选插入当前候选容器。
5. 1–3 码的 `;`/`'` 由 loader 直接清组码并提交简单鹤第 2/3 项；简单鹤项不足时回退豆包原生选择。4 码及以上仍走候选列表。
6. 宿主进程里的 RPC hook 在前台切换和托盘定时器中安装，负责旧的翻译/选择路径；当前关键映射不依赖它。
7. 空格、回车、退格、Shift、CapsLock、Tab、方向键等仍由豆包原生处理；loader 只维护自己的原始码生命周期。

当前模式由 **loader 单独发布原始码**。客户端 `RawReset()` 只有在旧式 `track_raw` 模式开启时才发布空码，避免客户端选词后的清码覆盖 loader 刚收到的下一个字母。音映射在 loader 低层按键层完成：只替换别名对的第二个键，豆包收到映射后的音，loader 仍保存用户原码供简单鹤查表。

## 4. 已支持版本与关键偏移

以下偏移都是相对模块基址的 RVA，不是绝对地址。ASLR 开启时必须加运行时模块基址。

### 4.1 豆包 1.0.0.23

- PE timestamp：`0x6AE856B7`
- SizeOfImage：`0x01F8D000`
- `input_state`：`0xF9A2A0`
- `assign_wide`：`0xE31780`
- `build_syllables`：`0xA91B60`
- `make_phrase`：`0xE67420`
- `insert_candidate`：`0x1052810`
- `candidate_count`：`0x1053FC0`
- 旧候选调用块：`0xF18AC0`
- `ranked_result`：`engine + 0x3A0`

### 4.2 豆包 1.1.1.12

- PE timestamp：`0x6B0174C1`
- SizeOfImage：`0x02092000`
- `input_state`：`0x105C410`
- `assign_wide`：`0xED5760`
- `build_syllables`：`0xB27230`
- `make_phrase`：`0xF12060`
- `insert_candidate`：`0x1159160`
- `candidate_count`：`0x1256DE0`
- `ranked_result`：`engine + 0x3A0`
- 当前 hook 点：`0x101274B`
- hook 点原始 5 字节：`45 84 FF 75 28`

`0x101274B` 位于外层候选更新函数 `0x1011CF0-0x10128E9` 内，紧接内层候选构建函数 `0x1011470-0x1011CD0` 的调用返回，并且在候选复制到当前页之前。选择这里是因为内层构建函数在部分路径会被跳过，只挂内层会偶发整块漏插简单鹤候选。

中继必须满足：

- 保存调用现场，包括通用寄存器、标志位和 XMM 寄存器。
- C++ 调用前对齐栈。
- 调用 `PrependEngine(engine)`，其中 `engine` 在该点位于 `rdi`。
- 恢复现场后重放原始 5 字节，再跳回 `site + 5`。
- 中继页必须设为可执行；当前实现使用 `PAGE_EXECUTE_READ` 并刷新指令缓存。

健康检查读取 `0x101274B` 的首字节，期望为 `0xE9`。旧实现检查的是 `0x1011C48`，源码已同步改成新点。

### 4.3 版本识别原则

- 已知版本走已知偏移。
- 跨版本扫描只接受 `.pdata` 中的函数入口。
- 不要用短字节串在整段 `.text` 里扫描函数入口；历史上命中过指令中间，导致无候选、卡顿甚至崩溃。
- 关键签名或 hook 点不符时安全拒绝挂接，不要强行写内存。

## 5. Linux 交叉编译

### 5.1 Debian/Ubuntu 依赖

```bash
sudo apt update
sudo apt install g++-mingw-w64-x86-64-posix binutils-mingw-w64-x86-64
```

### 5.2 构建

```bash
chmod +x build-linux.sh
./build-linux.sh
```

脚本只从 `PATH` 查找：

- `x86_64-w64-mingw32-g++`
- `x86_64-w64-mingw32-windres`

可以用环境变量覆盖：

```bash
CXX=/usr/bin/x86_64-w64-mingw32-g++ WINDRES=/usr/bin/x86_64-w64-mingw32-windres ./build-linux.sh
```

产物在 `dist/x64-guarded/`：

- `DoubaoTableHook.exe`
- `DoubaoTableHook.dll`

这是 **Windows PE 交叉编译**，不是 Linux ELF，也不是 Linux 输入法。运行时必须到 Windows 验收。

### 5.3 Windows 脚本的默认路径不要在 Linux 使用

`build.ps1` 是 Windows 本机脚本，默认 `E:\mingw64\bin` 只对原开发机有效。Linux 环境请忽略这个默认值，使用 `build-linux.sh`。

## 6. 当前功能规则

### 6.1 候选插入

- 简单鹤候选作为整块插入，不删除豆包原生词。
- 普通路径保持豆包原生双拼候选、动态调频和上下文联想。
- 简单鹤块统一带豆包外部候选标志。用户最终接受“所有简单鹤候选都带标志”，不要只给部分候选加标志。

### 6.2 四码规则

- ① 只在四码且排除 `ofyu` 时允许被豆包首选替换。
- 仅挂接单字模式只影响四码：过滤简单鹤多字词，保留简单鹤单字；前三码不受影响。

### 6.3 五码辅助码

- 只处理“两字词完整双拼四码 + 一个辅助字母”。
- 既筛简单鹤本地候选，也筛豆包原生四码候选池。
- 原生池通过跨线程缓存和 `cache_ready_seq/cache_code` 握手，快速直打第五码时使用。

### 6.4 大写与编辑键

- Shift + 小写字母形成的 `JW` 按纯字面大写处理，不参与简单鹤。
- CapsLock 大写字母不进入简单鹤原始码。
- `Avj` + 空格的预期是 `A站`。
- `GB` + `l` + 空格的预期是 `GB了`，不能残留成 `gbl`。
- Tab 映射豆包原生下一页 `=`；Tab、CapsLock、NumLock、ScrollLock、方向键不清空组码。

### 6.5 二三选

- 组码态 `;` 选第 2 个，`'` 选第 3 个。
- 无组码时 `;`/`'` 保持普通标点。
- loader 在 `;`/`'` 按下时保留原始码，下一个字母开始时惰性清码，避免 `j;w` 变成 `jw`。

### 6.6 音别名

只增加匹配支路，不替换原码：

- `xo` → `xq`
- `qo` → `qx`
- `cl` → `cs`
- `zl` → `zs`

映射位置：

- 四码：看 1-2、3-4。
- 五码：看 1-2、3-4；不看 4-5。
- 六码：看 1-2、3-4、5-6。
- 七码：看 1-2、3-4、5-6；第七码不参与。
- 八码：看 1-2、3-4、5-6、7-8。

别名支路只接收正常音形词，判定为 `entry.code.size() == UTF8字数 * 2`。这样不会把简词/简码带入别名结果，例如 `bkxq → 不可小觑` 这种码长与字数不匹配的条目不会作为别名新增。原码本身的结果仍原样保留。

## 7. 已验证与未验证

### 7.1 已实测或已通过

- Windows 源码独立构建通过。
- Linux 交叉编译脚本通过 Bash 语法检查；尚未在 Linux 上实际执行 MinGW 链接。
- 音别名单元测试通过：
  - 原码候选保留。
  - `cluh` 同时得到“从商”和“从上”。
  - `bkxo` 不会新增“不可小觑”。
  - 四码映射、五码边界、六/七/八码映射位置符合规则。
- 1.1.1.12 新 hook 点部署后读到 `E9`，中继页保护为 `r-x`，`ImeService` 进程存活且响应。
- 启动自守卫曾观察到：终止旧 loader、识别旧 hook、重启 `ImeService`、重新注入当前 DLL。
- 当前构建端到端实测：
  - 快速 `j;w + 空格 → 见我`
  - `ql; → 起来`
  - `bmy; → 不满意`
  - `j' → 进`
  - `bmy' → 兵马俑`
  - 单字模式下 `cluh → 从上、匆、从商……`
  - 普通模式下 `cluh → 从商、匆、从上……`，`bkxo → 冰袖、病休、并修……`

### 7.2 尚未解决或未完成验收

1. **偶发简单鹤整块消失**：用户报告约 20% 概率，前三候选变成豆包原生项。尚未稳定复现。外层 hook 迁移已完成部分端到端回归，但**没有完成 100 次压力测试和真实应用长时间验证**。
2. **快速 `j;w` 已通过当前构建实测**：loader 短码直选后，自动化 `j;w + 空格 → 见我`，`ql; → 起来`，`bmy; → 不满意`，`j' → 进`，`bmy' → 兵马俑`。仍需做 100 次压力回归和真实应用回归。
3. **候选就绪握手可能超时**：共享内存新增 `candidate_ready_seq/candidate_ready_code`，选择键最多等待 300ms。旧内层 hook 日志里出现过 `code=j ready_seq=0`，说明等待本身不能强制豆包建候选；外层 hook 迁移后的超时率未重新统计。
4. **音别名运行时已验证基础路径**：单字模式下 `cluh` 的豆包原生候选变为“从上、匆、从商……”；普通模式下同时有简单鹤“从商”和映射后原生候选。`bkxo` 在普通模式为“冰袖、病休、并修……”。尚未完成五码辅助码和 6–8 码句子压力测试。
5. **组码显示仍显示映射后的音**：低层按键映射让豆包收到 `csuh/bkxq`，界面因此显示映射后音，而不是用户原码 `cluh/bkxo`。客户端 `RpcPipe_GetCompTextUtf8` 覆盖不了新版豆包原生组码显示。若必须显示原码，需要进一步 hook 原生 composition 读取路径或改用影子候选方案。
6. **启动时显式重启 `ImeService` 的权限路径不够稳**：非管理员手动启动时曾记录 `CreateProcessW ... win32=740`（需要提升权限），之后由豆包看守进程自动拉起新服务。需要改成可靠的 elevated task/service-control 路径，而不是依赖看守进程。
7. **标志与表情候选插入顺序需回归**：用户最终要求简单鹤块统一带标志；表情/颜文字候选曾插到简单鹤第 2 项前面。当前块插入逻辑需在新 hook 点上重新验证。
8. **极少见退格污染未复现**：曾报告 `uiuik` 筛出词后，退格一次再输入 `o`，编码极小概率变成 `ui'ui'o`，首选“也”。没有稳定复现证据。
9. **辅助码快速输入握手需压力测试**：四码原生池缓存与第五码直打之间存在时序，需覆盖慢速、快速、退格改码、前台切换。
10. **兼容性只覆盖两个版本**：1.0.0.23 和 1.1.1.12。其他 x64 版本只能安全拒绝，不能宣称兼容。

## 8. 已知死路和教训

- 只挂内层候选构建函数不够；部分路径会跳过它。
- 单纯在选择键前 `Sleep` 等待不能强制豆包构建候选。
- Frida 跟踪 `candidate_count=0x1256DE0` 曾没有得到有效调用事件，可能被内联或不是选择路径；不要据此假设该函数是所有候选消费点的总入口。
- 不能用连续选择同一候选的方式做对照测试；豆包原生词库会动态调频。
- Windows 全局 DLL 消息钩子曾耗尽模块表，当前 loader 使用 `WH_KEYBOARD_LL`，不要轻易恢复旧全局 hook 方案。
- 客户端和 loader 同时写共享原始码会产生竞态；当前模式只让 loader 写。
- 修改中继时不要凭直觉算栈偏移。必须逐项核对 `push rbp`、寄存器压栈、`pushfq`、栈对齐和 XMM 保存区。
- 不要在同一个 `ImeService` 中混注不同构建的 DLL。先退出旧 loader，再重启服务。

## 9. Windows 验收流程

### 9.1 干净环境

1. 结束所有 `DoubaoTableHook.exe`。
2. 重启 `ImeService.exe`，确认没有旧 `DoubaoTableHook.dll`。
3. 启动新 exe，确认只有一个 loader、一个当前服务端 DLL。
4. 激活豆包输入法 profile，确认中文态、输入法打开状态和前台焦点。
5. 确认测试窗口真的是前台；否则按键会落到其他应用，结果无效。

### 9.2 最小回归表

| 输入 | 预期 | 重点 |
|---|---|---|
| `ql` | 简单鹤块在前，首项“强” | 候选栏和标志 |
| `ql;` | 上屏“起来” | 不能是表情或原生第 2 项 |
| `bmy;` | 上屏“不满意” | 二三选 |
| `j;w` + 空格 | 上屏“见我” | 快速连按不吞键、不串码 |
| `bkxo` | 有“冰袖”，不新增“不可小觑” | 别名与简词过滤 |
| `cluh` | 同时有“从商”“从上” | 原码保留、别名增加 |
| `uiuik` | 筛出“湿湿”等豆包原生词 | 五码辅助码原生池 |
| `Avj` + 空格 | `A站` | 大写前缀 |
| Shift + `jw` | 纯字面 `JW` | 不挂简单鹤 |
| CapsLock `GB`，再 `l` + 空格 | `GB了` | 大写不残留 |
| 组码中双击 CapsLock | 简单鹤挂接仍在 | 锁键不清码 |
| 组码中 Tab | 翻页且组码保留 | 不清码 |

### 9.3 压力验收

- 在干净词典中重复至少 100 次 `j;w` + 空格，必须全部为“见我”。
- 重复至少 100 次 `ql;`，必须全部为“起来”。
- 混合 1-8 码、退格、第五码辅助码、前台切换，统计 `candidate wait timeout` 和 `skip no_raw`。
- 每个用例记录 `ImeService` PID、loader PID、hook 日志和实际上屏文本。

## 10. 诊断设施

- 在 exe 同目录放空文件 `diag.flag` 可开启诊断。
- loader 日志：exe 同目录 `doubao-table-loader.log`。
- loader 按键日志：exe 同目录 `doubao-table-diag.log`。
- 服务端日志：`%LOCALAPPDATA%\DoubaoTableHook\<id>\doubao-table-diag.log`。
- 关键共享字段：
  - `raw_seq/raw_keys`
  - `active_seq`
  - `cache_ready_seq/cache_code`
  - `candidate_ready_seq/candidate_ready_code`
  - `foreground_pid`

发布前关闭 `diag.flag`。不要长期保留高频写盘日志。

## 11. Linux 原生开发的建议第一步

1. 先确认豆包 Linux 版的安装包、进程、输入法框架和候选 API；不要从 Windows 偏移开始硬搬。
2. 建立与 Windows 版相同的最小验收表，尤其是 `j;w`、`ql;`、五码辅助码和大写规则。
3. 先把“原始码跟踪 → 码表匹配 → 候选插入 → 提交”做成可观测管线，再接自守卫和开机启动。
4. 保留 Windows 虚拟机作为行为基准；Linux 实现与 Windows 版逐项对照候选顺序和上屏文本。
5. 在兼容性未知时选择拒绝注入/拒绝挂接，不要猜测偏移或写坏候选容器。

## 12. 法律与安全边界

- 本包不含账号、Cookie、API key、豆包安装文件或任何凭据。
- 不联网，不修改豆包安装目录，不自动下载数据。
- 逆向和 hook 行为可能触发输入法或安全软件保护；先在虚拟机或测试机验证。
- 二次开发者需要自行确认所在地区对逆向、hook 和分发的法律与平台政策要求。
