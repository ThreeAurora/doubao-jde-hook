# Progress Log

## Session: 2026-11-24

### Current Status
- Phase 1 进行中。

### Actions Taken
- 接管前会话，核对源码、运行时模块、进程和本地会话记录。
- 确认当前 hook 进程唯一，`ImeService` 只加载当前 `x64-selfheal` DLL；发现两个 ChatGPT 进程仍加载旧 `x64-live26` DLL。
- 建立豆包 TSF profile 激活脚本和确定性输入用例，排除手心输入法造成的假测试。
- 用 Frida 在真实 `make_phrase` 调用点捕获参数，确认插入候选编码序列为全 0，原生候选为有效音节编码。
- 提取并反汇编 `share-nailong` 内嵌 DLL，恢复其候选构造方式：单项码长序列，`make_phrase` 消费参数传 0。
- 移除错误的函数偏移扫描，保留已知 1.0.0.23 原生函数地址。
- 在干净 `ImeService` 上恢复原始 `share-nailong`，实测 `bmy + 空格 → 能`，无组码残留；用户确认当前可用。
- 应用户要求复核三个指定会话，提取 ①、单字模式、四码、调频、联想和简句的最终要求，并对照当前源码完成缺口审计；未修改运行逻辑。
- 修复 ①：仅四码且排除 `ofyu` 时替换；`aniw` 实测变“爱你”，`ck`、`ofyu` 的 ① 保留。
- 修复单字模式：只影响四码；`yidd` 单字模式为“一袋、翳、镒、一、一代、一带……”，前三码 `bmy` 仍为“并没有”优先。
- 移除普通路径本地静态全拼候选；实测选择“一代”后重打 `yidd`，原生顺序变为“一代、一袋”，动态调频恢复。
- 新增启动自守卫和退出清理；实测新 exe 终止旧 loader、重启污染 `ImeService`，退出后服务端无 hook DLL。
- 原生函数识别改为已知签名优先，跨版本扫描只接受 `.pdata` 函数入口，多义时拒绝挂接。
- 单文件 `share-guarded` 干净目录启动成功；开机任务已指向该 exe，`RunLevel=Highest`，重复启动不产生第二个 loader。
- 补齐 `;` 二选、`'` 三选；实测 `bmy; → 不满意`、`bmy' → 兵马俑`，无组码 `;` 保持标点。
- 同路径重复双击接管已验证：旧 PID `49604` 被终止，新 PID `34232` 成为唯一 loader，随后 `bmy; → 不满意` 冒烟通过。
- 开始适配豆包 `v1.1.1.12`：确认当前旧 hook 初始化返回 50，安全拒绝；已停止实验 hook 并重启干净 `ImeService`。
- 通过 PE `.pdata` 函数入口表和运行时探针定位新版全部候选函数与 `engine+0x3A0` 容器。
- 首次选定 `0x1011B78` 会被条件分支跳过；改挂汇聚点 `0x1011B54`。
- 修正中继相对 call 超 2GB 截断和栈对齐问题；当前等待有效前台窗口做最终输入回归。

### Test Results
| Test | Expected | Actual | Status |
|------|----------|--------|--------|
| 当前进程与模块检查 | 无重复当前 hook | ImeService 仅一份当前 DLL；发现两个 ChatGPT 旧 DLL | 部分通过 |
| 豆包 profile 输入 `n` | hook 日志出现 `code=n` 和候选插入 | 已出现 | 通过 |
| `bmy` 空格 | 首选上屏且组码清空 | 仍残留，已复现 | 失败 |
| `make_phrase` 参数探针 | 插入候选使用有效编码序列 | 实际为全 0 | 失败 |
| 原始 share-nailong 对照 | `bmy + 空格` 上屏且无残留 | `能`，无残留 | 通过 |
| 当前运行版本 | 用户认可的 share-nailong | 已恢复 | 通过 |
| 开机任务路径 | 与当前运行版本一致 | 仍指向 x64-selfheal | 待确认 |
| 三个会话需求审计 | 列出未完成/回退项 | 已完成清单，等待用户排序 | 通过 |
| 四码 ① 替换 | aniw 使用豆包首选 | 爱你 | 通过 |
| 非替换 ① | ck/ofyu 保留 ① | 均保留 | 通过 |
| 单字模式四码 | 原生首选加简单鹤单字 | 一袋、翳、镒、一 | 通过 |
| 单字模式前三码 | 不受影响 | bmy 仍为并没有优先 | 通过 |
| 原生动态调频 | 选词后顺序更新 | 一代、一袋顺序交换 | 通过 |
| 启动自守卫 | 旧 loader/服务端清理 | 已终止并重启 | 通过 |
| 退出清理 | 服务端补丁移除 | 无 DoubaoTableHook.dll | 通过 |
| 开机任务 | 当前 exe、最高权限、无重复 loader | 已满足 | 通过 |
| `;` 二选 | bmy; 上屏第二候选 | 不满意 | 通过 |
| `'` 三选 | bmy' 上屏第三候选 | 兵马俑 | 通过 |
| 无组码分号 | 保持普通标点 | ; | 通过 |

### Errors
| Error | Resolution |
|-------|------------|
| PowerShell 复杂命令引号错误 | 改为项目内 `.ps1` 文件执行 |
| TSF COM CLSID/IID 初次填写错误 | 查证官方接口定义后修正，激活返回 `S_OK` |
| Frida 拦截了过期偏移 | 按当前 DLL 调用点重新定位到 `0x5FDC` |

### 2026-11-25 单文件定版补充
| 项目 | 目标 | 实测结果 | 状态 |
|------|------|----------|------|
| 辅助码原生池 | 第五码筛豆包原生四码候选 | 快速 `uiuik → 湿湿、湿式、试试…` | 通过 |
| 大写不挂接 | Shift 大写不进入简单鹤 | `Shift+JW` 仅字面；`Avj` 空格 `A站` | 通过 |
| CapsLock | 大写字母不残留原始码 | `GB` + `l` 空格 `GB了` | 通过 |
| Tab 翻页 | Tab 映射原生 `=` | 组码保留，候选页切换 | 通过 |
| 启动环境 | 旧 loader/DLL 自动清理 | 仅一份 loader 与 `ImeService` | 通过 |
| 仓库清理 | 删除实验构建与临时产物 | 约 3.9 GB 降至约 0.29 GB；Temp `frida-*` 为 0 | 通过 |

### 2026-11-26 外层汇聚、选择握手与音别名

- 将 1.1.1.12 候选 hook 从内层 `0x1011C48` 迁到外层 `0x101274B`，覆盖内层构建被跳过的路径；中继重放原始 `45 84 FF 75 28`。
- 新增 `candidate_ready_seq/candidate_ready_code`，选择键和提交键在原始码清空前等待服务端完成当前码插入，最长 300ms，并记录超时。
- 客户端组码态 `;`/`'` 转数字 `2`/`3`；无组码保持标点。客户端 `RawReset()` 不再于 loader 单独管理模式发布空码，消除覆盖下一字母的竞态。
- 音别名只增不减：`xo→xq`、`qo→qx`、`cl→cs`、`zl→zs`，按 4-8 码成对位置映射；别名支路排除简词/简码。
- 别名单元测试通过：`cluh` 保留“从商”并增加“从上”；`bkxo` 保留“冰袖”且不新增“不可小觑”；五码边界与六/七/八码位置通过。
- 最新 Windows 构建成功，产物时间 `16:16:55`。尝试部署时旧 loader 已停止，但新 exe 以非管理员身份启动退出码 1；两次自动管理员授权审核超时，计划任务也不可访问，最新 loader 未启动。
- 当前 `ImeService` PID 20428 仍存活，但最新运行时输入回归尚未执行；不得将本轮标记为验收通过。

### 2026-11-26 音映射与短码直选实测

- 用户澄清音映射不限简单鹤：开启“仅挂接单字”时，豆包原生候选也必须按映射后的音生成。
- 将音映射下沉到 loader 低层按键层，只替换别名对的第二个键；loader 仍发布原码供简单鹤查表。服务端原生池缓存键改为映射后的音。
- 修复 `EnsureClientHookForForeground()` 从未调用的问题，在前台切换和托盘定时器中安装客户端 hook；但新版豆包组码显示仍走原生路径，客户端 GetComp 覆盖无效。
- 对 1～3 码增加 loader 直选：`;`/`'` 直接清组码并提交简单鹤第 2/3 项，项数不足时回退原生；4 码及以上仍走候选列表。
- 当前构建实测通过：`j;w + 空格 → 见我`、`ql; → 起来`、`bmy; → 不满意`、`j' → 进`、`bmy' → 兵马俑`。
- 单字模式下 `cluh` 原生候选为“从上、匆、从商……”；普通模式下 `cluh` 为“从商、匆、从上……”，`bkxo` 为“冰袖、病休、并修……”，证明音映射已作用于豆包原生池且简单鹤块仍保留。
- 已知限制：组码显示映射后的音（`csuh/bkxq`），不是用户原码；需另行 hook 原生 composition 读取路径或改用影子候选方案。

### 2026-11-26 深夜 音映射作用域修复

- 根因：`composition_active` 对 TSF 版豆包恒为 0（`ImmGetCompositionStringW` 返回空），音映射实际只凭 `chinese_input` 生效，所以切输入法/普通编辑时 `xo→xq` 照样改键。
- 改为以“服务端是否为这份 raw 建过候选”为准入证据：新增 `PollCandidateReady()`、`DoubaoVerifiedRaw()`，比对 `candidate_ready_seq/code` 与当前 raw 序号及内容，只有豆包引擎真的吃过这份码才替换第二个键。
- 客户端 hook 增加 `TsfCompositionActive()`（`CLSID_TF_ThreadMgr` → `GetFocus` → `ITfContextOwnerCompositionServices::EnumCompositions`）作为组码信号，仅按键/焦点消息时刷新；实测记事本与本测试窗仍返回 0，待查。
- Shift 处理重写：CapsLock 仍清空原码；Shift 按下不再清空（豆包 composition 不会因 Shift 结束）；孤立 Shift 抬起且已验证组码时注入 Esc 收掉豆包残留组码，消除 `x+shift+shift+a → 喜爱`。
- 已回滚 `MapAliasCode` 的两码映射与服务端映射查表，保持“原生池按映射音、简单鹤块按原码”的既有语义。
- 实测：英文/非组码 `x`+`o` → 文本 `xo`（不再变 q）；`bmy`+空格 → `并没有`；`x`+Shift×2+`a` → `xa`。
- 遗留：极快连打时服务端候选痕迹可能来不及建立，该次不映射（表现为偶尔音映射未生效，但绝不误改键）；TSF 组码信号未生效，需单独排查。

### 2026-11-26 深夜 Shift 上屏英文（用户确认修好）

- Shift 按下时若 raw 非空：注入 Esc 收掉豆包组码，再把 raw 原码用 `WM_CHAR` 直接投递到焦点控件，绕开输入法上屏为纯英文，随后放行 Shift 完成中英切换；一次 Shift 即到位。
- 对应实现：`FlushRawAsLiteral()`（`FocusedControl()` 经 `GetGUIThreadInfo` 取 hwndFocus）。
- 用户实测确认：`x` + 一次 Shift → `x` 上屏并切英文，不再需要按三次 Shift，也不再出现"喜爱"。
- 已知小副作用：若某宿主里单字母本就已直接上屏（不进豆包组码），再按 Shift 可能重复一个字母（记事本自动化测试出现 `xx`）。真实组码场景不受影响；如遇到再按宿主加判断。
- 当前运行版本：`dist/share-guarded/DoubaoTableHook.exe`，loader PID 47756（23:38:48 启动）。

### 2026-11-26 23:5x 关闭日志与"偶尔丢挂接"定位

- 用户实际运行的是 `E:\AAAAA\豆包简单鹤v5.6.exe`（23:38 那版 exe 的副本），它会自释放到
  `C:\Users\Administrator\AppData\Local\DoubaoTableHook\<hash>\`，每个释放目录都带 diag.flag，所以日志一直开着。
- 改为“无 diag.flag 时不写任何文件”：`LoaderLog` 构造先查 flag；`service_hook` 在无 flag 时清空
  `log_path/debug_path`，连一行 `service candidate hook installed` 也不落盘。
- 已把 `E:\AAAAA\豆包简单鹤v5.6.exe` 换成 23:53 编译的静默版并重启（PID 35004）。
- 清理：缓存目录下 134 个 `*.log` / `diag.flag` / `debug.flag` 共 11.2 MB 全部删除，项目 `dist/share-guarded` 里的日志也删净；
  新释放目录只剩 `DoubaoTableHook.dll + code_table.txt + aux1.tsv`。
- 丢挂接原因（机制层面）：
  1) 服务端 `PrependCodeTable` 读的是“当前 raw”，而豆包构建候选是异步的。快打时 raw 已领先一键，
     服务端拿到更长的码去查表 → 匹配不到 → 这一次不插简单鹤块。
  2) 清码瞬间（空格提交、Esc、Shift、CapsLock、`;'` 直选）raw 已空，豆包又触发一次候选重建 → `code.empty()` 直接 skip。
  3) 1-3 码只插 3 项，表内前 3 项与当前语义无关时，视觉上也像“没挂接”。
- 可选修法（未做）：给 ControlState 加 `raw_stamp`，服务端发现 raw 刚发布且长度大于组码长度时按前缀回退一次；
  代价是可能插入过时前缀的候选（错词），风险高于“少一次挂接”，需用户确认再动。
- 缓存清理：`Local\DoubaoTableHook\` 下 76 个历史版本目录，仅保留当前使用的
  `01DD7DBE38E6EEF3`；占用由 359.8 MB 降至 3.8 MB（释放约 356 MB）。清理后 `bmy`+空格 仍出 `并没有`，进程 PID 35004 正常。




