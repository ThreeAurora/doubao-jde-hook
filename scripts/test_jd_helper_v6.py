# -*- coding: utf-8 -*-
"""jd_helper_v6（无触发键版）状态机冒烟测试
================================================================
不装钩子、不碰真实键盘：把合成按键喂进 _hook_inner，
把 send_text / send_vk_letters / send_vk_tap / commit_sync 全部打桩后验证行为。

用法: python test_jd_helper_v6.py
"""
import ctypes
import importlib.util
import os
import sys
import time

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

PYW = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '外挂', 'jd_helper_v6.pyw')
spec = importlib.util.spec_from_file_location('jd6', PYW)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

# ---- 打桩（绝不能真的注入键盘）----
m.TABLE_ALL = {'a': ['啊', '爱', '爱情'], 'aa': ['阿', '啊啊'], 'mm': ['密密麻麻'],
               'aiz': ['艾'], 'zzzz': ['字1', '字2', '字3']}
m.TABLE_READY = True
sent, logs = [], []
m.send_text = lambda s: sent.append(('uni', s))          # 上屏词 / 中文标点
m.send_vk_letters = lambda s: sent.append(('vk', s))     # 字母串补发（真实按键）
m.send_vk_tap = lambda vk, ext=False: sent.append(('tap', vk))
m.commit_sync = lambda w: sent.append(('commit', w))
m.log = lambda s: logs.append(s)

FAILS = []
FAKE_FG = [0x1111]
m.user32.GetForegroundWindow = lambda: FAKE_FG[0]

A, Z, SPACE, ESC, BACK, ENTER = 0x41, 0x5A, 0x20, 0x1B, 0x08, 0x0D
SEMI, QUOTE, CTRL_L, SHIFT_L, ALT_L, J, C = 0xBA, 0xDE, 0xA2, 0xA0, 0xA4, 0x4A, 0x43


def press(vk, down=True):
    kb = m.KBDLLHOOKSTRUCT()
    kb.vkCode = vk
    kb.scanCode = 0
    kb.flags = 0
    lp = ctypes.cast(ctypes.pointer(kb), ctypes.c_void_p).value
    return m._hook_inner(0, m.WM_KEYDOWN if down else m.WM_KEYUP, lp)


def tap(vk, gap=0.01):
    press(vk, True)
    time.sleep(gap)
    press(vk, False)


def reset():
    sent.clear()
    m.clear_buf()
    m.mods.clear()
    m.zh_map.clear()
    m.shift_held.clear()
    m.shift_tap = False
    m.trigger_armed = False
    m.pass_until = 0.0
    m.enabled = True
    FAKE_FG[0] = 0x1111
    m.last_fg = FAKE_FG[0]
    sent.clear()


def zh_now():
    return m.fg_zh(FAKE_FG[0])


def check(name, cond, extra=''):
    print(('  [PASS] ' if cond else '  [FAIL] ') + name + (('  ' + extra) if extra else ''))
    if not cond:
        FAILS.append(name)


print('AUTO_MODE=%s  TRIGGER_VK=%02X' % (m.AUTO_MODE, m.TRIGGER_VK))
assert m.AUTO_MODE is True, '本测试针对无触发键模式'

# 1 默认中文态 + 字母接管
reset()
check('默认中文态', zh_now() is True)
check('中文态：字母被吞', press(A) == 1)
check('字母进缓冲', m.snapshot() == ['a'], str(m.snapshot()))

# 2 Shift 单击切态
reset()
tap(SHIFT_L)
check('Shift 单击 -> 英文态', zh_now() is False)
check('英文态：字母放行', press(A) != 1)
check('英文态：缓冲为空', m.snapshot() == [])
tap(SHIFT_L)
check('再 Shift 单击 -> 中文态', zh_now() is True)

# 3 Shift+字母 不切态、字母透传
reset()
press(SHIFT_L, True)
r = press(A)
press(SHIFT_L, False)
check('Shift+字母 不切态', zh_now() is True)
check('Shift+字母 字母透传', r != 1)
m.mods.clear()

# 4 Ctrl+Space 切态
reset()
press(CTRL_L, True)
r = press(SPACE)
press(CTRL_L, False)
check('Ctrl+Space 切到英文态', zh_now() is False)
check('Ctrl+Space 的空格透传', r != 1)
m.mods.clear()
m.zh_map.clear()

# 5 状态按窗口独立
reset()
FAKE_FG[0] = 0x2222
m.last_fg = 0x2222
tap(SHIFT_L)
check('窗口B 变英文态', m.fg_zh(0x2222) is False)
check('窗口A 仍是中文态', m.fg_zh(0x1111) is True)
FAKE_FG[0] = 0x1111
m.zh_map.clear()
m.last_fg = 0x1111

# 6 ★ 缓冲为空时空格必须透传（v6 的第一个严重 bug）
reset()
r = press(SPACE)
check('★ 缓冲空：空格透传（不吞）', r != 1, 'ret=%s' % r)
check('★ 没有注入假空格', ('uni', ' ') not in sent, str(sent))

# 7 缓冲为空时 Esc / 回车也透传
reset()
check('★ 缓冲空：Esc 透传', press(ESC) != 1)
check('★ 缓冲空：回车透传', press(ENTER) != 1)

# 8 空格命中 -> 直出首选
reset()
press(A)
press(SPACE)
check('空格命中 => 上屏首选', ('commit', '啊') in sent, str(sent))

# 9 不命中 -> 字母用真实按键补发 + 空格用真实按键补发
reset()
press(Z)
press(Z)
press(SPACE)
check('★ 不命中：字母按真实按键补发', ('vk', 'zz') in sent, str(sent))
check('★ 不命中：空格按真实按键补发', ('tap', SPACE) in sent, str(sent))
check('★ 不命中：没用 Unicode 假发字母', ('uni', 'zz') not in sent, str(sent))

# 10 数字 2 = 码表②选（一码）
reset()
press(A)
press(0x32)
check('一码数字2 => ②选', ('commit', '爱') in sent, str(sent))

# 11 ★ 四码也能用数字选次选
reset()
for vk in (0x5A, 0x5A, 0x5A, 0x5A):      # zzzz
    press(vk)
check('四码进缓冲', m.snapshot() == ['z', 'z', 'z', 'z'], str(m.snapshot()))
press(0x32)
check('★ 四码数字2 => ②选', ('commit', '字2') in sent, str(sent))

# 12 分号 / 引号选位（四码）
reset()
for vk in (0x5A, 0x5A, 0x5A, 0x5A):
    press(vk)
press(SEMI)
check('四码分号 => ②选', ('commit', '字2') in sent, str(sent))
reset()
for vk in (0x5A, 0x5A, 0x5A, 0x5A):
    press(vk)
press(QUOTE)
check('四码引号 => ③选', ('commit', '字3') in sent, str(sent))

# 13 带修饰键透传（Ctrl+C）
reset()
press(CTRL_L, True)
r = press(C)
press(CTRL_L, False)
check('Ctrl+C 透传', r != 1)
m.mods.clear()

# 14 ★ 超出码长：交还豆包并放行后续输入
reset()
for vk in (0x42, 0x49, 0x52, 0x55):      # biru（4 键进缓冲）
    press(vk)
check('4 键全在缓冲', m.snapshot() == ['b', 'i', 'r', 'u'], str(m.snapshot()))
r = press(0x55)                          # 第 5 键 u
check('★ 第5键：整串按真实按键交还豆包', ('vk', 'biru') in sent and ('vk', 'u') in sent, str(sent))
check('★ 第5键被吞（不重复透传）', r == 1, 'ret=%s' % r)
check('★ 已进入放行', m.pass_until > time.time())
r = press(0x4F)                          # 第 6 键 o -> 应放行
check('★ 放行期内后续字母透传', r != 1, 'ret=%s' % r)
r = press(SPACE)                         # 空格应透传（让豆包上屏候选）
check('★ 放行期内空格透传', r != 1, 'ret=%s' % r)

# 15 放行过期后恢复接管
reset()
m.pass_until = time.time() - 1
r = press(A)
check('放行过期后恢复接管', r == 1, 'ret=%s' % r)

# 16 退格回退
reset()
press(A)
press(A)
press(BACK)
check('退格回退一位', m.snapshot() == ['a'], str(m.snapshot()))

# 17 其他键补发缓冲但保持接管态
reset()
press(A)
press(ENTER)
check('回车补发缓冲', ('vk', 'a') in sent, str(sent))
press(A)
check('回车后仍是接管态', m.snapshot() == ['a'], str(m.snapshot()))

# 18 总开关
reset()
press(CTRL_L, True)
press(ALT_L, True)
press(J)
press(ALT_L, False)
press(CTRL_L, False)
check('Ctrl+Alt+J 关掉接管', m.enabled is False)
check('关闭后字母透传', press(A) != 1)
m.mods.clear()

# 19 切到放行时补发缓冲
reset()
press(A)
tap(SHIFT_L)
check('切放行时补发缓冲', ('vk', 'a') in sent, str(sent))

print()
if FAILS:
    print('失败 %d 项: %s' % (len(FAILS), FAILS))
    sys.exit(1)
print('全部通过')
sys.exit(0)
