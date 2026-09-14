# -*- coding: utf-8 -*-
"""jd_helper_v5 状态机冒烟测试
================================================================
不装钩子、不碰真实键盘：直接把合成按键事件喂进 _hook_inner，
把 send_text / commit_sync / send_trigger_native 换成记录器，验证行为。

用法: python test_jd_helper_v5.py
"""
import ctypes
import importlib.util
import os
import sys

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

PYW = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                   '..', '外挂', 'jd_helper_v5.pyw')
spec = importlib.util.spec_from_file_location('jd5', PYW)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

# ---- 词表打桩（不读真实 txt）----
m.TABLE_ALL = {'a': ['啊', '爱', '爱情'], 'aa': ['阿', '啊啊'], 'mm': ['密密麻麻']}
m.TABLE_READY = True

# ---- 记录器 ----
sent = []
m.send_text = lambda s: sent.append(('text', s))
m.commit_sync = lambda w: sent.append(('commit', w))
m.send_trigger_native = lambda: sent.append(('trigger-native', ''))

FAILS = []


def press(vk, down=True, scan=0, flags=0):
    kb = m.KBDLLHOOKSTRUCT()
    kb.vkCode = vk
    kb.scanCode = scan
    kb.flags = flags
    lp = ctypes.cast(ctypes.pointer(kb), ctypes.c_void_p).value
    return m._hook_inner(0, m.WM_KEYDOWN if down else m.WM_KEYUP, lp)


def reset():
    sent.clear()
    m.disarm()
    m.mods.clear()


def check(name, cond, extra=''):
    print(('  [PASS] ' if cond else '  [FAIL] ') + name + (('  ' + extra) if extra else ''))
    if not cond:
        FAILS.append(name)


TRIG = m.TRIGGER_VK
A = 0x41
Z = 0x5A
SPACE = 0x20
ESC = 0x1B
BACK = 0x08
SEMI = 0xBA
CTRL_L = 0xA2
RET = 0x0D

print('触发键 VK=0x%02X' % TRIG)

# 1 触发键本身被吞
reset()
r = press(TRIG)
check('触发键被吞掉(return 1)', r == 1, 'ret=%s' % r)
check('触发键进入编码态', m.armed)

# 2 字母被吞进缓冲
reset()
press(TRIG)
r = press(A)
check('字母被吞(return 1)', r == 1, 'ret=%s' % r)
check('字母进缓冲', m._snapshot() == ['a'], str(m._snapshot()))

# 3 空格命中一码首选
reset()
press(TRIG); press(A); press(SPACE)
check('空格命中 => 上屏首选', ('commit', '啊') in sent, str(sent))
check('命中后退出编码态', not m.armed)

# 4 空格未命中 => 字母 + 空格原样补发（零损失）
reset()
press(TRIG); press(Z); press(Z); press(SPACE)
check('未命中 => 补发字母+空格',
      ('text', 'zz') in sent and ('text', ' ') in sent, str(sent))

# 5 数字键选②（缓冲 1 键）
reset()
press(TRIG); press(A); press(0x32)
check('数字 2 => 上屏②选', ('commit', '爱') in sent, str(sent))

# 6 数字键无该选位 => 补发字母+数字
reset()
press(TRIG); press(A); press(0x33)   # 'a' 有 3 选，改测无第 4 位的场景
reset()
press(TRIG); press(0x4D); press(0x4D); press(0x32)   # mm 只有 1 选 -> 无②选
check('数字 2 无该选位 => 补发 mm + 2',
      ('text', 'mm') in sent and ('text', '2') in sent, str(sent))

# 7 分号选②
reset()
press(TRIG); press(A); press(SEMI)
check('分号 => 上屏②选', ('commit', '爱') in sent, str(sent))

# 8 引号选③
reset()
press(TRIG); press(A); press(0xDE)
check('引号 => 上屏③选', ('commit', '爱情') in sent, str(sent))

# 9 再按一次触发键（缓冲空）=> 补发触发键本身
reset()
press(TRIG); press(TRIG)
check('空缓冲再按触发键 => 补发该键原生', ('trigger-native', '') in sent, str(sent))
check('补发后解除编码态', not m.armed)

# 10 Esc 取消 + 字母补发
reset()
press(TRIG); press(A); press(ESC)
check('Esc => 字母补发', ('text', 'a') in sent, str(sent))

# 11 退格回退缓冲
reset()
press(TRIG); press(A); press(A); press(BACK)
check('退格回退一位', m._snapshot() == ['a'], str(m._snapshot()))

# 12 缓冲满 4 键后第 5 字母 => 全部补发 + 解除
reset()
press(TRIG)
for vk in (0x41, 0x42, 0x43, 0x44, 0x45):
    press(vk)
check('超 4 键 => 补发 abcd + e',
      ('text', 'abcd') in sent and ('text', 'e') in sent, str(sent))

# 13 修饰键按下时触发键不触发（避免误吞 Ctrl+Alt+J 之类）
reset()
press(CTRL_L)                      # Ctrl 按下
r = press(TRIG)
check('Ctrl 按下时触发键放行', r != 1, 'ret=%s' % r)
check('Ctrl 按下时不进入编码态', not m.armed)
m.mods.clear()

# 14 总开关 Ctrl+Alt+J
m.mods.update({m.VK_CTRL_L, m.VK_ALT_L})
before = m.enabled
press(0x4A)                        # J
check('Ctrl+Alt+J 翻转总开关', m.enabled != before, 'enabled=%s' % m.enabled)
m.enabled = True

# 15 注入事件被忽略（不吞自己的补发键）
reset()
press(TRIG)
kb = m.KBDLLHOOKSTRUCT(); kb.vkCode = A; kb.flags = m.LLKHF_INJECTED
lp = ctypes.cast(ctypes.pointer(kb), ctypes.c_void_p).value
r = m._hook_inner(0, m.WM_KEYDOWN, lp)
check('注入事件放行', r != 1, 'ret=%s' % r)

print()
if FAILS:
    print('失败 %d 项: %s' % (len(FAILS), FAILS))
    sys.exit(1)
print('全部通过')
sys.exit(0)
