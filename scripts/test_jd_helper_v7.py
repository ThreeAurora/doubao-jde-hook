# -*- coding: utf-8 -*-
"""jd_helper_v7（透传版）状态机冒烟测试
================================================================
不装钩子、不碰真实键盘、不碰真实剪贴板：
把合成按键喂进 _hook_inner，把 send_* / clip_* / ime_chinese / commit_sync 打桩后验证行为。
最后单独测真实的 commit_sync（paste 路径）。

用法: python test_jd_helper_v7.py
"""
import ctypes
import importlib.util
import os
import sys
import threading
import time

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

PYW = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '外挂', 'jd_helper_v7.pyw')
spec = importlib.util.spec_from_file_location('jd7', PYW)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

# ---- 打桩（绝不能真的注入键盘 / 碰剪贴板）----
m.TABLE_ALL = {'a': ['啊', '爱'],
               'ab': ['阿吧'],
               'df': ['地方'],
               'aiz': ['艾'],
               'zzzz': ['字1', '字2', '字3'],
               'mmmm': ['密密麻麻']}
m.TABLE_READY = True
sent, logs, clip = [], [], {'text': None}
m.log = lambda s: logs.append(s)
m.send_keys_batch = lambda evs: sent.append(('keys', tuple(evs)))
m.send_text = lambda s: sent.append(('uni', s))
m.send_backspaces = lambda n: sent.append(('bs', n))
m.clip_get = lambda: clip['text']
m.clip_set = lambda s: (clip.__setitem__('text', s), True)[1]

REAL_COMMIT = m.commit_sync
m.commit_sync = lambda w, n=0: sent.append(('commit', w, n))

FAILS = []
FAKE_FG = [0x1111]
CN = [True]
MODS = [False]                       # Ctrl/Alt/Win 是否按下（_mods_down 打桩）
m.user32.GetForegroundWindow = lambda: FAKE_FG[0]
m.ime_chinese = lambda: CN[0]
m._query_cn_state = lambda: None        # 测试环境无真实窗口：探测一律"失败"，不写窗口记忆
m._mods_down = lambda: MODS[0]

A, Z, B, I, R, U, M_, O = 0x41, 0x5A, 0x42, 0x49, 0x52, 0x55, 0x4D, 0x4F
SPACE, ESC, BACK, ENTER = 0x20, 0x1B, 0x08, 0x0D
D1, D2, D3 = 0x31, 0x32, 0x33
SEMI, QUOTE = 0xBA, 0xDE
CTRL_L, ALT_L, SHIFT_L, J, C, V = 0xA2, 0xA4, 0xA0, 0x4A, 0x43, 0x56


def press(vk, down=True, wp=None, injected=False):
    kb = m.KBDLLHOOKSTRUCT()
    kb.vkCode = vk
    kb.scanCode = 0
    kb.flags = m.LLKHF_INJECTED if injected else 0
    lp = ctypes.cast(ctypes.pointer(kb), ctypes.c_void_p).value
    return m._hook_inner(0, wp or (m.WM_KEYDOWN if down else m.WM_KEYUP), lp)


def press_via_guard(vk):
    """走外层 hook_proc（带异常保险丝）"""
    kb = m.KBDLLHOOKSTRUCT()
    kb.vkCode = vk
    kb.scanCode = 0
    kb.flags = 0
    lp = ctypes.cast(ctypes.pointer(kb), ctypes.c_void_p).value
    return m.hook_proc(0, m.WM_KEYDOWN, lp)


def type_code(letters):
    for ch in letters:
        press(0x41 + (ord(ch) - 97))


def reset():
    sent.clear()
    logs.clear()
    clip['text'] = None
    m.buf_clear()
    CN[0] = True
    MODS[0] = False
    FAKE_FG[0] = 0x1111
    m.last_fg = FAKE_FG[0]
    # Shift 自维护状态复位（左右 Shift 按下集合、修饰键集合、按窗口记忆一并清空）
    m._shift_down_t = 0.0
    m._shift_with_key = False
    m._shift_down.clear()
    m._mods_now.clear()
    m.ENG_SELF = False
    m.ENG_BY_WINDOW.clear()
    # 剪贴板借用状态复位
    m._clip_ours = None
    m._clip_orig = None
    m._clip_orig_valid = False
    m._clip_last_paste = 0.0
    m._clip_restore_at = 0.0


def check(name, cond, extra=''):
    print(('  [PASS] ' if cond else '  [FAIL] ') + name + (('  ' + extra) if extra else ''))
    if not cond:
        FAILS.append(name)


def committed():
    return [s for s in sent if s[0] == 'commit']


print('COMMIT_MODE=%s  SPACE_MAX_LEN=%d  DIGIT_MAX_LEN=%d  SEMI_LEN_OK=%s'
      % (m.COMMIT_MODE, m.SPACE_MAX_LEN, m.DIGIT_MAX_LEN, m.SEMI_LEN_OK))

# 1 ★ 字母必须透传给豆包（候选 UI 正常的关键）
reset()
r = press(A)
check('★ 字母透传（豆包能收到）', r != 1, 'ret=%s' % r)
check('★ 字母进缓冲', m.buf_get() == ['a'], str(m.buf_get()))
check('★ 字母透传时零注入', not sent, str(sent))

# 2 退格透传 + 回退缓冲
reset()
press(A)
press(A)
r = press(BACK)
check('退格透传', r != 1, 'ret=%s' % r)
check('退格回退一位', m.buf_get() == ['a'], str(m.buf_get()))

# 3 1 键 + 空格命中 -> 吞空格 + 提交首选
reset()
press(A)
r = press(SPACE)
check('1键空格：吞掉（ret=1）', r == 1, 'ret=%s' % r)
check('1键空格：提交首选且退格1', committed() == [('commit', '啊', 1)], str(sent))

# 4 ★ 4 键 + 空格必须归豆包
reset()
type_code('zzzz')
r = press(SPACE)
check('★ 4键空格：透传给豆包', r != 1, 'ret=%s' % r)
check('★ 4键空格：绝不提交', not committed(), str(sent))

# 5 缓冲为空时空格透传
reset()
r = press(SPACE)
check('缓冲空：空格透传', r != 1, 'ret=%s' % r)
check('缓冲空：零注入', not sent, str(sent))

# 6 不命中（码不在表）+ 空格 -> 原样透传，零注入
reset()
type_code('zzz')          # 3 键，'zzz' 不在表里
r = press(SPACE)
check('★ 不命中：空格透传', r != 1, 'ret=%s' % r)
check('★ 不命中：零注入（不伪造空格）', not sent, str(sent))

# 7 数字 1~2 键命中 -> 选位
reset()
press(A)
r = press(D2)
check('1键数字2：吞掉', r == 1, 'ret=%s' % r)
check('1键数字2：②选', committed() == [('commit', '爱', 1)], str(sent))

# 8 ★ 3 键 + 数字 -> 归豆包
reset()
type_code('aiz')
r = press(D1)
check('★ 3键数字1：透传（归豆包）', r != 1, 'ret=%s' % r)
check('★ 3键数字1：零提交', not committed(), str(sent))

# 9 ★ 4 键 + 分号 -> 码表②选
reset()
type_code('zzzz')
r = press(SEMI)
check('★ 4键分号：吞掉', r == 1, 'ret=%s' % r)
check('★ 4键分号：②选', committed() == [('commit', '字2', 4)], str(sent))

# 10 ★ 4 键 + 引号 -> 码表③选
reset()
type_code('zzzz')
r = press(QUOTE)
check('★ 4键引号：③选', committed() == [('commit', '字3', 4)], str(sent))

# 11 ★ 3 键 + 分号 -> 透传（SEMI_LEN_OK 不含 3）
reset()
type_code('aiz')
r = press(SEMI)
check('★ 3键分号：透传', r != 1, 'ret=%s' % r)
check('★ 3键分号：零提交', not committed(), str(sent))

# 12 2 键 + 分号 -> 码表②选
reset()
type_code('ab')
r = press(SEMI)
check('2键分号：②选（ab 只有一个候选 -> 忽略）', r == 1, 'ret=%s' % r)

# 13 ★ 英文态：一律透传（连空格也不碰）
reset()
CN[0] = False
press(A)
r = press(SPACE)
check('★ 英文态：空格透传', r != 1, 'ret=%s' % r)
check('★ 英文态：零注入', not sent, str(sent))

# 14 英文态下数字也不碰
reset()
CN[0] = False
press(A)
r = press(D2)
check('英文态：数字透传', r != 1, 'ret=%s' % r)

# 14b ★ 用户报的具体 bug：英文态输 df 不空格 -> 切回中文 -> 空格，不得误上屏"地方"
reset()
CN[0] = False                       # 英文态
press(0x44)                         # d
press(0x46)                         # f
check('英文态：d f 不入缓冲', m.buf_get() == [], str(m.buf_get()))
CN[0] = True                        # 切回中文
r = press(SPACE)
check('★ 英文态输码切中文空格：不透传替换（不吞空格）', r != 1, 'ret=%s' % r)
check('★ 英文态输码切中文空格：零注入', not sent, str(sent))

# ---- 14c~14g ★★ 本次用户报的 bug：Shift 单击切英后 s+空格误上屏固定词"三" ----
# 豆包单击 Shift 切中英，但标准 Imm 转换模式查询常年谎报中文；所以外挂自维护语言标志
# ENG_SELF：Shift 单击（短按抬起、期间没按别的键、Ctrl/Alt 未按）= 翻转，英文态时全透传。
# 与 14b 不同：14b 靠打桩 ime_chinese=False 模拟英文态；这里走真实的 ENG_SELF 逻辑链。

_orig_ime = m.ime_chinese
_orig_gk = m.user32.GetKeyState
_orig_gak = m.user32.GetAsyncKeyState
m.user32.GetKeyState = lambda k: 0            # CapsLock 未锁
m.user32.GetAsyncKeyState = lambda k: 0       # Shift 已松开（英文态最关键场景）
m.ime_chinese = lambda: CN[0] and not m.ENG_SELF

# 14c 单击 Shift（短按抬起）→ 自维护英文 ENG_SELF=True
reset()
m.ENG_SELF = False
m._shift_down_t = 0.0
m._shift_with_key = False
press(SHIFT_L)
time.sleep(0.02)
press(SHIFT_L, down=False)
check('★ 单击Shift→自维护英文', m.ENG_SELF is True, 'ENG_SELF=%s' % m.ENG_SELF)

# 14c2 ★★ 慢单击（>250ms）也必须切——用户切换输入法常按得慢，按时长卡判定就永远
# 切不回来、固定词全部失效（09-15 用户报"词库消失"的真根因：ENG_SELF 卡死在英文态）
reset()
m.ENG_SELF = False
m._shift_down_t = 0.0
m._shift_with_key = False
press(SHIFT_L)
time.sleep(0.5)                             # 慢按 500ms 再抬
press(SHIFT_L, down=False)
check('★ 慢单击(500ms)也切，不卡死', m.ENG_SELF is True, 'ENG_SELF=%s' % m.ENG_SELF)
m.ENG_SELF = True                           # 卡死在英文态的场景：再慢单击一次应能切回
m._shift_down_t = 0.0
m._shift_with_key = False
press(SHIFT_L)
time.sleep(0.4)
press(SHIFT_L, down=False)
check('★ 慢单击从英文切回中文，解除卡死', m.ENG_SELF is False, 'ENG_SELF=%s' % m.ENG_SELF)

# 14d 按住 Shift 打了别的键（临时大写）→ 不算切换，ENG_SELF 不翻转
reset()
m.ENG_SELF = False
m._shift_down_t = 0.0
press(SHIFT_L)                               # 按住
press(0x44)                                  # 按住期间打了字母（真实环境这里会标记临时大写）
m._shift_with_key = True                     # 与真实 _hook_inner 的标记一致
press(SHIFT_L, down=False)
check('★ Shift+字母临时大写不翻转', m.ENG_SELF is False, 'ENG_SELF=%s' % m.ENG_SELF)

# 14e ★★ Ctrl+Shift / Alt+Shift 组合（Windows 默认切输入语言/布局快捷键）→ **不**翻转
#（2026-09-16 返修：旧版把 Alt+Shift/Ctrl+Shift 当"按一次切一次"翻转 ENG_SELF，用户按含
#  Alt/Ctrl 的组合键时外挂以为切了中英、豆包实际没变 → 状态脱钩，"按 Alt 后外挂明显失效"。
#  用户铁律：Shift 与其他任何键组合一律不触发切换，只有纯单个 Shift 单击才切。）
reset()
m.ENG_SELF = False
m._shift_down_t = 0.0
m._shift_with_key = False
press(CTRL_L)                                # Ctrl 按住（先按 Ctrl 再按 Shift）
press(SHIFT_L)
press(SHIFT_L, down=False)                   # Ctrl 按住时 Shift 抬起 = Ctrl+Shift：不得切
check('★ Ctrl+Shift 组合不翻转', m.ENG_SELF is False, 'ENG_SELF=%s' % m.ENG_SELF)
reset()
m.ENG_SELF = False
m._shift_down_t = 0.0
m._shift_with_key = False
press(ALT_L)                                 # Alt 按住（Alt+Shift = 切输入语言）
press(SHIFT_L)
press(SHIFT_L, down=False)
press(ALT_L, down=False)                     # Alt 抬起 → 修饰键集合应随之清空
check('★ Alt+Shift 组合不翻转', m.ENG_SELF is False, 'ENG_SELF=%s' % m.ENG_SELF)
# 组合键结束后各修饰键都松开 → 修饰键集合清空，后续纯 Shift 单击不受污染
check('★ Alt+Shift 后修饰键已清空', not m._mods_now, '_mods_now=%s' % m._mods_now)

# 15d ★ Shift 先按、Ctrl 后按（Shift+Ctrl 组成快捷键）同样组合，不翻转
reset()
m.ENG_SELF = True
m._shift_down_t = 0.0
m._shift_with_key = False
press(SHIFT_L)                               # Shift down
press(CTRL_L)                                # Ctrl down（Shift 按住期内按修饰键 = 组合）
press(CTRL_L, down=False)
press(SHIFT_L, down=False)
check('★ Shift+Ctrl 组合不翻转', m.ENG_SELF is True, 'ENG_SELF=%s' % m.ENG_SELF)

# 15e Shift 先按、Alt 后按（Shift+Alt）同样组合，不翻转
reset()
m.ENG_SELF = True
m._shift_down_t = 0.0
m._shift_with_key = False
press(SHIFT_L)
press(ALT_L)
press(ALT_L, down=False)
press(SHIFT_L, down=False)
check('★ Shift+Alt 组合不翻转', m.ENG_SELF is True, 'ENG_SELF=%s' % m.ENG_SELF)

# 15f ★ 被组合键"按歪"停在英文态后，纯 Shift 单击仍可正常切回（切换能力不受损）
reset()
m.ENG_SELF = True                            # 假设之前被组合键误翻成英文
m._shift_down_t = 0.0
m._shift_with_key = False
press(SHIFT_L)
press(SHIFT_L, down=False)                   # 纯 Shift 单击 → 应翻回中文
check('★ 组合键后纯 Shift 单击仍可切回', m.ENG_SELF is False, 'ENG_SELF=%s' % m.ENG_SELF)

# 15g Win 键按住 + Shift（如 Win+Shift+S 系统截图前的 Shift 落下）→ 组合，不翻转
reset()
m.ENG_SELF = True
m._shift_down_t = 0.0
m._shift_with_key = False
press(0x5B)                                  # 左 Win 按住
press(SHIFT_L)
press(SHIFT_L, down=False)
check('★ Win+Shift 组合不翻转', m.ENG_SELF is True, 'ENG_SELF=%s' % m.ENG_SELF)

# 14m ★★ Shift+Enter 换行不得翻转（用户最新复现：Shift+Enter 后挂与输入法不同步，
# 必须把豆包切到英文才打得动中文固定词）。根因：旧版靠 GetAsyncKeyState(Shift) 实时
# 查询标记"杂键"，Shift+Enter 快速连按时异步键状态读不准，被误判成"单击切换"把
# ENG_SELF 翻反。现改为事件驱动：Shift 按住窗口内任何非 Shift/Ctrl/Alt/Win 键都算杂键。
reset()
m.ENG_SELF = True                            # 假设正处于英文态（豆包英文）
m._shift_down_t = 0.0
m._shift_with_key = False
press(SHIFT_L)                               # Shift down
press(0x0D)                                  # Enter down（Shift+Enter 换行）→ 自动标杂键
press(0x0D, down=False)                      # Enter up
press(SHIFT_L, down=False)                   # Shift up → 不得翻转
check('★ Shift+Enter 换行不翻转', m.ENG_SELF is True, 'ENG_SELF=%s' % m.ENG_SELF)
# 且 Shift+Enter 之后单击 Shift 仍能正常切回（切换能力不受损）
m._shift_down_t = 0.0
m._shift_with_key = False
press(SHIFT_L)
press(SHIFT_L, down=False)
check('★ Shift+Enter 后单击 Shift 仍可切回', m.ENG_SELF is False, 'ENG_SELF=%s' % m.ENG_SELF)

# 14n Shift+方向键（选中文本等）同样不翻转
reset()
m.ENG_SELF = True
m._shift_down_t = 0.0
m._shift_with_key = False
press(SHIFT_L)
press(0x25)                                  # Shift+左箭头（窗口内杂键）
press(0x25, down=False)
press(SHIFT_L, down=False)
check('★ Shift+方向键不翻转', m.ENG_SELF is True, 'ENG_SELF=%s' % m.ENG_SELF)

# 14o ★★ 左右 Shift 同时按下 = 组合（不是"单击切换"），ENG_SELF 不得翻转
#（用户最新复现：同时按左右 Shift 后挂与输入法不同步，和 Shift+Enter 一样的误判。根因：
#  旧逻辑把第二颗 Shift(vk 0xA1) 当"修饰键"放行，第一颗抬起就被误判成"单击切换"翻转。
#  现用 _shift_down 集合按 vk 区分左右两颗：第二颗落下即标杂键，任何一颗在位期间抬起都
#  不算"单击抬起"，最后一颗抬起发现期间有杂键也不翻转。）
reset()
m.ENG_SELF = True
press(SHIFT_L)                               # 左 Shift 按下（第一颗）
press(0xA1)                                  # 右 Shift 按下（第二颗 = 组合）→ 自动标杂键
press(0xA1, down=False)                      # 右 Shift 抬起（左还按着 → 不判切换）
press(SHIFT_L, down=False)                   # 左 Shift 抬起（期间有杂键 → 不得翻转）
check('★ 左右 Shift 同时按下不翻转', m.ENG_SELF is True, 'ENG_SELF=%s' % m.ENG_SELF)
# 先抬左后抬右的顺序同样不翻转
m.ENG_SELF = True
press(0xA1)                                  # 右 Shift 按下（第一颗）
press(SHIFT_L)                               # 左 Shift 按下（第二颗）
press(SHIFT_L, down=False)                   # 先抬左
press(0xA1, down=False)                      # 再抬右 → 不得翻转
check('★ 左右同按先抬左也不翻转', m.ENG_SELF is True, 'ENG_SELF=%s' % m.ENG_SELF)

# 14p 左右同按之后单颗 Shift 仍能正常切换（切换能力不受损）
press(SHIFT_L)
press(SHIFT_L, down=False)
check('★ 左右同按后单击 Shift 仍可切回', m.ENG_SELF is False, 'ENG_SELF=%s' % m.ENG_SELF)

# 14q 长按触发同一颗 Shift 的重发 WM_KEYDOWN → 不重复计数，抬起照常算单击切换
#（重发事件若不忽略，_shift_down 会被顶到 >1，反而把自己误判成"左右同按"）
reset()
m.ENG_SELF = False
press(SHIFT_L)                               # 按下
press(SHIFT_L)                               # 长按重发（vk 已在集合 → 忽略）
press(SHIFT_L)                               # 再次重发
press(SHIFT_L, down=False)
check('★ 长按重发不重复计数，抬起照常切换', m.ENG_SELF is True, 'ENG_SELF=%s' % m.ENG_SELF)

# 14r ★★ 启动校准：豆包停在英文态时双击软件 → 自维护标志必须跟随到英文（全透传）
#（用户报的"必须在豆包是中文状态下双击它打开"。根因：启动时 ENG_SELF 硬编码 False=中文，
#  豆包实际英文态 → 之后打的字母全进码缓冲、空格一裁决就吐固定词。修复：启动瞬间做一次
#  原始探测 _query_cn_state()（不含 ENG_SELF 兜底），探测到英文就把标志校准为英文：
#  外挂全程透传、不动豆包状态；探测失败按中文兜底，不误伤中文输入。）
_orig_qcn = m._query_cn_state
reset()
m._query_cn_state = lambda: False             # 探测：豆包英文态
m.ENG_SELF = False
m.sync_eng_self_start()
check('★ 豆包英文态启动 → ENG_SELF=开', m.ENG_SELF is True, 'ENG_SELF=%s' % m.ENG_SELF)
m._query_cn_state = lambda: True              # 探测：豆包中文态
m.ENG_SELF = True
m.sync_eng_self_start()
check('★ 豆包中文态启动 → ENG_SELF=关', m.ENG_SELF is False, 'ENG_SELF=%s' % m.ENG_SELF)
m._query_cn_state = lambda: None              # 探测失败（无前台窗口/查询无响应）→ 兜底中文
m.ENG_SELF = True
m.sync_eng_self_start()
check('★ 探测失败启动 → 兜底为英文态关(不误伤中文)', m.ENG_SELF is False, 'ENG_SELF=%s' % m.ENG_SELF)
m._query_cn_state = _orig_qcn                 # 还原打桩

# 14s ★★ 按窗口记忆：豆包按输入焦点窗口中英态，外挂必须跟窗记（用户报的"A窗英文/B窗中文，
# 切回A外挂还当中文，失挂接"）。行为：
#   · Shift 单击只翻转当前前台窗口的记忆；
#   · 切到"从没见过"的窗口 → 探测一次作初始记忆；
#   · 已见过的窗口 → 保留已有记忆，不被不可靠探测覆盖。
reset()
m._query_cn_state = lambda: None              # 探测失败场景：不写记忆
press(SHIFT_L)                                # A 窗(0x1111) Shift 单击切英
press(SHIFT_L, down=False)
check('★ A窗Shift切英 → A窗记英文', m._eng_for(0x1111) is True,
      'win=%s eng=%s' % (m.ENG_BY_WINDOW, m.ENG_SELF))
check('★ A窗记英文不污染兜底之外', m.ENG_BY_WINDOW.get(0x1111) is True, str(m.ENG_BY_WINDOW))

# 切 B 窗(0x2222)：首次见到 + 探测到中文 → B窗初始记忆=中文
FAKE_FG[0] = 0x2222
m._query_cn_state = lambda: True
press(0x41)                                   # 触发切窗口检测（探测中文 → B窗记中文）
check('★ 切B窗首次探测中文 → B窗记中文', m.ENG_BY_WINDOW.get(0x2222) is False,
      'win=%s eng=%s' % (m.ENG_BY_WINDOW, m.ENG_SELF))

# 切回 A 窗：有记忆 → 不被覆盖，仍是英文
FAKE_FG[0] = 0x1111
m._query_cn_state = lambda: True              # 就算探测谎报中文也不许洗掉 A 窗记忆
press(0x41)
check('★ 切回A窗：已有记忆不被探测覆盖', m._eng_for(0x1111) is True,
      'win=%s eng=%s' % (m.ENG_BY_WINDOW, m.ENG_SELF))

# B 窗继续打字/切英互不影响：A=英文 B=中文 并存
check('★ A/B两窗状态并存互不干扰', m._eng_for(0x1111) is True and m._eng_for(0x2222) is False,
      str(m.ENG_BY_WINDOW))
FAKE_FG[0] = 0x1111
m._query_cn_state = _orig_qcn

# 14f ★★ 用户原始复现：单击 Shift 切英 → s → 空格 → 不得上屏"三"（Imm 谎报中文也不怕）
reset()
m.ENG_SELF = False
press(SHIFT_L)
time.sleep(0.02)
press(SHIFT_L, down=False)                   # 单击切英
check('★ 切英后 ENG_SELF=True', m.ENG_SELF is True)
CN[0] = True                                 # Imm 谎报中文（豆包实测如此）
press(0x53)                                  # s
check('★ 英文态 s 不入缓冲', m.buf_get() == [], str(m.buf_get()))
r = press(SPACE)
check('★ 英文态 s+空格不弹三（空格放行）', r != 1, 'ret=%s' % r)
check('★ 英文态 s+空格零注入', not committed(), str(sent))

# 14g 再单击一次 Shift 切回中文（ENG_SELF 翻转回 False）→ 正常命中，中文输入不受影响
reset()
m.ENG_SELF = False                           # 再单击 Shift 后自维护标志=英文态关（中文）
press(0x44); press(0x46)                     # 中文态打 df
check('中文态 df 入缓冲', m.buf_get() == ['d', 'f'], str(m.buf_get()))
r = press(SPACE)
check('中文态 df+空格照常命中', r == 1 and committed() == [('commit', '地方', 2)], str(sent))

# 还原打桩与自维护标志，不污染后续用例
m.user32.GetKeyState = _orig_gk
m.user32.GetAsyncKeyState = _orig_gak
m.ime_chinese = _orig_ime
m.ENG_SELF = False

# ---- 14h~14j ★★ 本次用户报的 bug：PowerToys 把 Alt+WASD 重映射成方向键 ----
# 用户按住 Alt 连按两次 A（光标左移两次）后按 j+空格，上屏了"aj=安静"——残留的 a
# 混进组码缓冲。根因：Alt+字母在低级钩子是 WM_SYSKEYDOWN（未被当组合处理）+ 组合被
# PowerToys 吃掉后残留字母的 Alt 状态被清除、_mods_down() 失效。修复：SYSKEYDOWN 一律
# 清缓冲放行；注入键/组合键刷新"组合窗口"，窗口内字母一律不当码。

LEFT = 0x25                                  # VK_LEFT（PowerToys 注入的方向键）

# 14h ★★ 用户原始复现：Alt+A 两次（SYSKEYDOWN）→ 按 j → 空格 → 不得上屏任何固定词
reset()
m._combo_t = 0.0                            # 清组合窗口，确保走 SYSKEYDOWN 分流本身
press(0x41, wp=m.WM_SYSKEYDOWN)             # Alt+A 第一次：系统组合键
check('★ Alt+A(系统键)：a 不入缓冲', m.buf_get() == [], str(m.buf_get()))
press(0x41, wp=m.WM_SYSKEYDOWN)             # Alt+A 第二次
press(J)                                    # 紧随组合的 j
check('★ Alt组合后 j 不当码（缓冲仍空）', m.buf_get() == [], str(m.buf_get()))
r = press(SPACE)
check('★ Alt+A,A+j+空格：空格放行、零裁决', r != 1 and not committed(),
      'ret=%s %s' % (r, sent))

# 14i ★ 注入方向键（PowerToys 吃掉 Alt+A 后）会刷新组合窗口，紧跟的残留字母不当码
reset()
m._combo_t = 0.0
press(LEFT, injected=True)                  # PowerToys 注入的左箭头
press(0x41)                                 # 紧跟的残留 a（普通 WM_KEYDOWN，Alt 状态已被清除）
check('★ 注入方向键后残留字母：a 不当码', m.buf_get() == [], str(m.buf_get()))
press(J)
press(SPACE)
check('★ 注入场景空格：零裁决', not committed(), str(sent))

# 14j ★ 普通打字不受影响：无组合键、无注入，字母照常入缓冲、空格照常裁决
reset()
m._combo_t = 0.0
press(0x44); press(0x46)
check('★ 无组合：df 入缓冲', m.buf_get() == ['d', 'f'], str(m.buf_get()))
r = press(SPACE)
check('★ 无组合：df+空格照常命中', r == 1 and committed() == [('commit', '地方', 2)],
      str(sent))

# 14k ★★ 外挂自己上屏注入（退格/直发）不得刷新组合窗口——命中固定词后紧跟打字必须正常
#（上一版"任何注入键都刷新窗口"，导致命中后 250ms 内继续打的组码被误清 → 反应迟钝、
#  偶发打豆包默认码、;'失灵。已修：只有光标移动类注入才刷新窗口。）
reset()
m._combo_t = 0.0
press(0x08, injected=True)                  # 外挂上屏注入的退格（SendInput）—不得激活窗口
press(0x44)                                 # 紧跟打字 d
check('★ 注入退格不刷新窗口：d 照常入缓冲', m.buf_get() == ['d'], str(m.buf_get()))
press(0x46)
press(SPACE)                                # df+空格照常裁决命中
check('★ 注入退格后 df+空格照常命中', committed() == [('commit', '地方', 2)], str(sent))

# 14l ★★ 只有光标移动类注入才刷新窗口（方向键刷新=PowerToys 场景兜底仍在）
reset()
m._combo_t = 0.0
press(LEFT, injected=True)                  # 注入方向键 → 激活组合窗口
press(0x41)                                 # 窗口内字母不当码
check('★ 方向键注入仍刷新窗口：a 不当码', m.buf_get() == [], str(m.buf_get()))
press(0x50)                                 # p 也在窗口内 → 继续不当码
check('★ 窗口内的 p 也不当码', m.buf_get() == [], str(m.buf_get()))
time.sleep(0.3)                             # 等窗口过期
press(0x44); press(0x46)                    # 窗口过期后恢复正常
check('★ 窗口过期后 df 照常入缓冲', m.buf_get() == ['d', 'f'], str(m.buf_get()))

# 15 ★ 修饰键按下时的字母组合（Ctrl+C / Alt+F）不进缓冲，原样透传
reset()
press(A)                             # 先有一个正常字母在缓冲里
MODS[0] = True
r = press(C)                         # Ctrl+C：应清缓冲 + 放行，不把 c 当码
check('★ 修饰键组合：字母透传', r != 1, 'ret=%s' % r)
check('★ 修饰键组合：清空缓冲', m.buf_get() == [], str(m.buf_get()))
check('★ 修饰键组合：零注入', not sent, str(sent))
MODS[0] = False

# 16 无修饰键的普通字母照常进缓冲（j 就是一个正常码）
reset()
r = press(J)
check('普通字母进缓冲（j）', m.buf_get() == ['j'], str(m.buf_get()))
check('普通字母零注入', not sent, str(sent))

# 16b 修饰键本身透传（Ctrl 不进缓冲）
reset()
r = press(CTRL_L)
check('Ctrl 键透传且不进缓冲', r != 1 and m.buf_get() == [], str(m.buf_get()))

# 17 切窗口清缓冲
reset()
press(A)
FAKE_FG[0] = 0x2222
press(A)
check('切窗口清空缓冲', m.buf_get() == ['a'], str(m.buf_get()))

# 18 Esc 清缓冲且透传
reset()
press(A)
r = press(ESC)
check('Esc 透传', r != 1, 'ret=%s' % r)
check('Esc 清空缓冲', m.buf_get() == [], str(m.buf_get()))

# 19 其他键（回车）清缓冲且透传
reset()
press(A)
r = press(ENTER)
check('回车透传', r != 1, 'ret=%s' % r)
check('回车清空缓冲', m.buf_get() == [], str(m.buf_get()))

# 20 真实 commit_sync 的 paste 路径：设剪贴板 -> 退格 -> Ctrl+V
# 注：模块默认已是 direct（直发），粘贴路径用例要显式切回 paste 才测得到
reset()
m.COMMIT_MODE = 'paste'
box = {'v': '原内容'}
m.clip_get = lambda: box['v']
m.clip_set = lambda s: (box.__setitem__('v', s), True)[1]
REAL_COMMIT('艾', 3)
check('paste：退格 3 下', ('bs', 3) in sent, str(sent))
check('paste：剪贴板被设成词', box['v'] == '艾', repr(box['v']))
ctrl_v = [s for s in sent if s[0] == 'keys' and any(e[0] == V for e in s[1])]
check('paste：发出了 Ctrl+V', bool(ctrl_v), str(sent))

# 21 paste 不可用时降级直发
reset()
m.clip_set = lambda s: False
REAL_COMMIT('艾', 2)
check('paste 失败 -> 降级直发', ('uni', '艾') in sent, str(sent))
check('降级时也退格', ('bs', 2) in sent, str(sent))
m.clip_get = lambda: clip['text']
m.clip_set = lambda s: (clip.__setitem__('text', s), True)[1]

# ---- 21b~21f ★ 剪贴板竞态（历史 bug：快打时把剪贴板里的旧内容打上屏）----

def _clip_box(init):
    """可控剪贴板盒：把 clip_get/clip_set 都指向同一个 dict。"""
    box = {'v': init}
    m.clip_get = lambda: box['v']
    m.clip_set = lambda s: (box.__setitem__('v', s), True)[1]
    return box


# 21b 连续快打：剪贴板必须停在"最后一个词"，原始内容只记一次
reset()
box = _clip_box('用户的旧内容')
REAL_COMMIT('甲', 1)
REAL_COMMIT('乙', 1)
check('★ 连打：剪贴板=最后一个词', box['v'] == '乙', repr(box['v']))
check('★ 连打：没被还原成上一个词', m._clip_ours == '乙', repr(m._clip_ours))
check('★ 连打：记录的是用户原始内容', m._clip_orig == '用户的旧内容', repr(m._clip_orig))

# 21c 到期还原 -> 还的是"用户原始内容"
m._clip_restore_at = 0.0
m.clip_restore_step()
check('★ 还原后=用户原始内容', box['v'] == '用户的旧内容', repr(box['v']))
check('★ 还原后占用标记清空', m._clip_ours is None)

# 21d 未到期绝不还原（连打过程中剪贴板要保持是我们的词）
reset()
box = _clip_box('用户的旧内容')
REAL_COMMIT('甲', 1)
m._clip_restore_at = time.time() + 100
m.clip_restore_step()
check('★ 未到期不还原', box['v'] == '甲', repr(box['v']))

# 21e 用户自己动过剪贴板 -> 放弃还原，绝不覆盖他
reset()
box = _clip_box('用户的旧内容')
REAL_COMMIT('甲', 1)
box['v'] = '用户新复制的东西'
m._clip_restore_at = 0.0
m.clip_restore_step()
check('★ 用户动过则放弃还原', box['v'] == '用户新复制的东西', repr(box['v']))

# 21f ★ 两次粘贴之间有最小间隔（保证上一次 Ctrl+V 先被消费掉）
reset()
box = _clip_box('x')
_vtimes = []
_orig_cv = m._send_ctrl_v
m._send_ctrl_v = lambda: (_vtimes.append(time.time()), _orig_cv())[1]
REAL_COMMIT('甲', 1)
REAL_COMMIT('乙', 1)
m._send_ctrl_v = _orig_cv
check('★ 连打两次都发了 Ctrl+V', len(_vtimes) == 2, str(len(_vtimes)))
_gap = (_vtimes[1] - _vtimes[0]) if len(_vtimes) == 2 else -1
check('★ 两次粘贴有最小间隔', _gap >= m.CLIP_SETTLE * 0.8,
      'gap=%.3fs 要求>=%.3fs' % (_gap, m.CLIP_SETTLE * 0.8))

# 21g ★★ 集成复现：目标应用"延迟读剪贴板"，粘出来的必须始终是本次要上屏的词
#
# 这是主人报的那个 bug 的根因模型：Ctrl+V 只是把按键排进目标队列，
# 目标**过一会儿**才真去读剪贴板。这中间剪贴板要是被改写/还原，就粘错了。
# 模型里目标 40ms 后才读（< CLIP_SETTLE=120ms，正常应用的量级）。
# 备注：若目标消费比 CLIP_SETTLE 还慢，本方案就挡不住了 —— 那时的正解是 COMMIT_MODE='direct'。
reset()
box = {'v': None}
m.clip_get = lambda: box['v']
m.clip_set = lambda s: (box.__setitem__('v', s), True)[1]

pasted = []
CONSUME_DELAY = 0.04


def _fake_ctrl_v():
    """异步读：模拟目标窗口稍后才去读剪贴板（故意不 join，让竞态有机会发生）。"""
    def read_later():
        time.sleep(CONSUME_DELAY)
        pasted.append(box['v'])
    threading.Thread(target=read_later, daemon=True).start()


_orig_cv3 = m._send_ctrl_v
m._send_ctrl_v = _fake_ctrl_v
REAL_COMMIT('甲', 1)
REAL_COMMIT('乙', 1)
REAL_COMMIT('丙', 1)
m._send_ctrl_v = _orig_cv3
time.sleep(0.4)                       # 等所有延迟读取落地
check('★★ 延迟消费下三次粘贴都对', pasted == ['甲', '乙', '丙'], str(pasted))

m.clip_get = lambda: clip['text']
m.clip_set = lambda s: (clip.__setitem__('text', s), True)[1]

# ---- 21h~21j 设置文件 & direct 模式 ----

# 21h 设置文件解析
_cfg = m._parse_config('# 注释行\n上屏方式 = direct\n粘贴最小间隔 = 0.5\n'
                       '乱七八糟没有等号\n还原延迟=1.5\n')
check('★ 设置：解析「上屏方式」', _cfg.get('commit_mode') == 'direct', str(_cfg))
check('★ 设置：解析数字项（有无空格都行）',
      _cfg.get('clip_settle') == '0.5' and _cfg.get('clip_restore_delay') == '1.5',
      str(_cfg))

# 21i 应用设置：非法值必须被忽略，不能被写坏
m.COMMIT_MODE = 'paste'
m._apply_config({'commit_mode': '乱写'})
check('★ 设置：非法值被忽略', m.COMMIT_MODE == 'paste', m.COMMIT_MODE)
m._apply_config({'commit_mode': 'direct'})
check('★ 设置：direct 生效', m.COMMIT_MODE == 'direct', m.COMMIT_MODE)

# 21j ★ direct 模式：上屏全程零剪贴板操作
reset()
touched = []
m.clip_get = lambda: (touched.append('get'), 'x')[1]
m.clip_set = lambda s: (touched.append('set'), True)[1]
m.COMMIT_MODE = 'direct'
REAL_COMMIT('艾', 2)
check('★ direct：零剪贴板操作', touched == [], str(touched))
check('★ direct：退格 + 直发都有', ('bs', 2) in sent and ('uni', '艾') in sent, str(sent))

m.COMMIT_MODE = 'paste'
m.clip_get = lambda: clip['text']
m.clip_set = lambda s: (clip.__setitem__('text', s), True)[1]

# 22 ime_chinese 的真实实现可调用且返回布尔
check('ime_chinese() 返回布尔', isinstance(m.ime_chinese(), bool), repr(m.ime_chinese()))

# 22b 词表路径跟随脚本：_find_dict() 必须给出一个真实存在的 .txt
check('_find_dict() 路径是 .txt', str(m.DICT_PATH).lower().endswith('.txt'), str(m.DICT_PATH))
check('_find_dict() 文件存在', os.path.exists(m.DICT_PATH), str(m.DICT_PATH))

# 23 保险丝：回调内异常不会掀翻键盘
reset()
orig_push = m.buf_push


def boom(c):
    raise RuntimeError('boom')


m.buf_push = boom
try:
    r = press_via_guard(A)
    check('★ 回调异常被吞，不抛到系统', True, 'ret=%s' % r)
except Exception as e:
    check('★ 回调异常被吞，不抛到系统', False, repr(e))
m.buf_push = orig_push

# ---- 21k 托盘切换：set_commit_mode + 写回 AppData 记忆文件（用临时目录隔离，不碰真实文件） ----
import tempfile

_orig_mem = m.MEMORY_FILE
_tmp = tempfile.mkdtemp(prefix='jd_test_cfg_')
m.MEMORY_FILE = os.path.join(_tmp, 'config.txt')

# 21k-1 不存在的记忆文件 -> 切换后自动创建
m.COMMIT_MODE = 'paste'
ret = m.set_commit_mode('direct')
mem_ok = os.path.exists(m.MEMORY_FILE) and open(m.MEMORY_FILE, encoding='utf-8').read().strip() == 'direct'
check('★ 托盘切换：direct 落地到 AppData 记忆文件', ret == 'direct' and mem_ok, m.MEMORY_FILE)

# 21k-2 已有旧值 -> 覆盖为新选择
m.set_commit_mode('paste')
mem_ok = os.path.exists(m.MEMORY_FILE) and open(m.MEMORY_FILE, encoding='utf-8').read().strip() == 'paste'
check('★ 托盘切换：往返切到 paste 并覆盖记忆', m.COMMIT_MODE == 'paste' and mem_ok, m.MEMORY_FILE)

# 21k-3 非法值 -> 拒绝，保持当前
before = m.COMMIT_MODE
m.set_commit_mode('乱写')
check('★ 托盘切换：非法值被拒绝', m.COMMIT_MODE == before, m.COMMIT_MODE)

m.MEMORY_FILE = _orig_mem

print()
if FAILS:
    print('失败 %d 项: %s' % (len(FAILS), FAILS))
    sys.exit(1)
print('全部通过')
sys.exit(0)
