# -*- coding: utf-8 -*-
"""前台输入法状态探针（HKL / VK_KANA）
================================================================
用途：找一条「外挂能跨进程读到前台中/英文态」的路，替代反引号触发键。

测项：
  A 列出系统全部键盘布局（HKL + KLID + Layout Text），找豆包
  B 轮询前台窗口线程的 HKL、AttachThreadInput 后的 VK_KANA 状态
    6 秒时自动模拟一次单击 Shift，观察哪个量会变

用法: python hkl_probe.py [轮询秒数, 默认 14]
"""
import ctypes
import sys
import time
from ctypes import POINTER, byref, c_int, c_ubyte, c_ulong, c_void_p, c_wchar_p

import ctypes.wintypes as wt

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

user32 = ctypes.WinDLL('user32', use_last_error=True)
kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
imm32 = ctypes.WinDLL('imm32')

user32.GetForegroundWindow.restype = wt.HWND
user32.GetWindowThreadProcessId.argtypes = [wt.HWND, POINTER(c_ulong)]
user32.GetWindowThreadProcessId.restype = c_ulong
user32.GetKeyboardLayout.argtypes = [c_ulong]
user32.GetKeyboardLayout.restype = c_void_p
user32.GetKeyboardLayoutList.argtypes = [c_int, POINTER(c_void_p)]
user32.GetKeyboardLayoutList.restype = c_int
user32.AttachThreadInput.argtypes = [c_ulong, c_ulong, wt.BOOL]

LANG_NAMES = {0x0804: 'zh-CN', 0x0409: 'en-US', 0x0411: 'ja', 0x0412: 'ko'}


def klid_text(hkl):
    """HKL -> 注册表 KLID 文本"""
    lang = hkl & 0xFFFF
    dev = (hkl >> 16) & 0xFFFF
    return '%04X%04X' % (dev, lang)


def layout_text(hkl):
    """从注册表读该键盘布局的显示名"""
    import winreg
    key = klid_text(hkl)
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r'SYSTEM\CurrentControlSet\Control\Keyboard Layouts\%s' % key) as k:
            txt, _ = winreg.QueryValueEx(k, 'Layout Text')
            desc = ''
            try:
                desc, _ = winreg.QueryValueEx(k, 'Layout Display Name')
            except OSError:
                pass
            return '%s%s' % (txt, (' / ' + desc) if desc else '')
    except OSError:
        return '(未注册)'


def part_a():
    print('=' * 74)
    print('A. 系统键盘布局列表')
    n = user32.GetKeyboardLayoutList(0, None)
    arr = (c_void_p * n)()
    user32.GetKeyboardLayoutList(n, arr)
    for i in range(n):
        hkl = arr[i] or 0
        lang = hkl & 0xFFFF
        print('  [%d] HKL=%08X  lang=%04X(%s)  KLID=%s  %s' %
              (i, hkl, lang, LANG_NAMES.get(lang, '?'), klid_text(hkl), layout_text(hkl)))
    print()


def poll(secs):
    print('=' * 74)
    print('B. 轮询前台线程输入法状态 %.0f 秒（6 秒时模拟单击 Shift）' % secs)
    me = kernel32.GetCurrentThreadId()
    ks = (c_ubyte * 256)()
    last = None
    t0 = time.time()
    toggled = False
    while time.time() - t0 < secs:
        fg = user32.GetForegroundWindow()
        tid = user32.GetWindowThreadProcessId(fg, None)
        hkl = user32.GetKeyboardLayout(tid) or 0
        user32.AttachThreadInput(me, tid, True)
        kana = user32.GetKeyState(0x15) & 0xFFFF          # VK_KANA
        user32.GetKeyboardState(ks)
        kana_ks = ks[0x15]
        user32.AttachThreadInput(me, tid, False)
        cur = (hkl, kana, kana_ks)
        if cur != last:
            print(' [%5.2fs] hwnd=%s tid=%d HKL=%08X lang=%04X(%s) KLID=%s  '
                  'VK_KANA(GetKeyState)=%04X byte(GetKeyboardState)=%02X' %
                  (time.time() - t0, hex(fg or 0), tid, hkl, hkl & 0xFFFF,
                   LANG_NAMES.get(hkl & 0xFFFF, '?'), klid_text(hkl), kana, kana_ks))
            last = cur
        if not toggled and time.time() - t0 > 6:
            toggled = True
            user32.keybd_event(0x10, 0x2A, 0, 0)
            user32.keybd_event(0x10, 0x2A, 2, 0)
            print(' >>> 已模拟单击 Shift')
        time.sleep(0.1)
    print('=' * 74)
    print('判读：Shift 前后 HKL 变 => HKL 可作为中/英态信号；VK_KANA toggle 变 => 另一条路')


def main():
    secs = float(sys.argv[1]) if len(sys.argv) > 1 else 14.0
    part_a()
    poll(secs)
    return 0


if __name__ == '__main__':
    sys.exit(main())
