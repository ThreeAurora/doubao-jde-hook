# -*- coding: utf-8 -*-
"""IMM 兼容层状态探针（最后一条低成本路）
================================================================
测：对前台窗口 ImmGetContext + ImmGetConversionStatus / ImmGetDefaultIMEWnd
    + IMC_GETCONVERSIONMODE，轮询看 Shift 切中英是否被反映。
（豆包是 TSF 输入法，理论上不填 IMM 兼容层；这是封口证据。）

用法: python imm_probe.py [轮询秒数, 默认 14]
"""
import ctypes
import sys
import time
from ctypes import POINTER, byref, c_ulong, c_void_p, c_size_t, c_ushort

import ctypes.wintypes as wt

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

user32 = ctypes.WinDLL('user32', use_last_error=True)
imm32 = ctypes.WinDLL('imm32')

user32.GetForegroundWindow.restype = wt.HWND
imm32.ImmGetContext.argtypes = [wt.HWND]
imm32.ImmGetContext.restype = c_void_p
imm32.ImmGetConversionStatus.argtypes = [c_void_p, POINTER(c_ulong), POINTER(c_ulong)]
imm32.ImmGetConversionStatus.restype = wt.BOOL
imm32.ImmReleaseContext.argtypes = [wt.HWND, c_void_p]
imm32.ImmGetDefaultIMEWnd.argtypes = [wt.HWND]
imm32.ImmGetDefaultIMEWnd.restype = wt.HWND

WM_IME_CONTROL = 0x283
IMC_GETCONVERSIONMODE = 0x0001
IMC_GETOPENSTATUS = 0x0005
SMTO_ABORTIFHUNG = 0x0002

CMODE = {0: 'ALPHANUMERIC(英文/直接)',
         0x1: 'NATIVE(中文)',
         0x8: 'SYMBOL',
         0x400: 'KATAKANA',
         0x40: 'FULLSHAPE? '}


def read_all(hwnd):
    out = []
    # IMM 上下文
    himc = imm32.ImmGetContext(hwnd)
    if himc:
        mode = c_ulong(0)
        sent = c_ulong(0)
        ok = imm32.ImmGetConversionStatus(himc, byref(mode), byref(sent))
        imm32.ImmReleaseContext(hwnd, himc)
        out.append('ImmGetConversionStatus(ok=%d)=%s sentence=%d' %
                   (ok, CMODE.get(mode.value, hex(mode.value)), sent.value))
    else:
        out.append('ImmGetContext=NULL')
    # 默认 IME 窗口
    ime = imm32.ImmGetDefaultIMEWnd(hwnd)
    if ime:
        res = c_size_t(0)
        m = -1
        if user32.SendMessageTimeoutW(ime, WM_IME_CONTROL, IMC_GETCONVERSIONMODE, 0,
                                      SMTO_ABORTIFHUNG, 50, byref(res)):
            m = res.value
        o = -1
        if user32.SendMessageTimeoutW(ime, WM_IME_CONTROL, IMC_GETOPENSTATUS, 0,
                                      SMTO_ABORTIFHUNG, 50, byref(res)):
            o = res.value
        out.append('IMEWnd mode=%s open=%s' % (hex(m) if m >= 0 else 'ERR',
                                               o if o >= 0 else 'ERR'))
    else:
        out.append('ImmGetDefaultIMEWnd=NULL')
    return ' | '.join(out)


def main():
    secs = float(sys.argv[1]) if len(sys.argv) > 1 else 14.0
    print('轮询 %.0f 秒（6 秒时模拟单击 Shift）……' % secs)
    last = None
    t0 = time.time()
    toggled = False
    while time.time() - t0 < secs:
        fg = user32.GetForegroundWindow()
        cur = read_all(fg)
        if cur != last:
            print(' [%5.2fs] hwnd=%s  %s' % (time.time() - t0, hex(fg or 0), cur))
            last = cur
        if not toggled and time.time() - t0 > 6:
            toggled = True
            user32.keybd_event(0x10, 0x2A, 0, 0)
            user32.keybd_event(0x10, 0x2A, 2, 0)
            print(' >>> 已模拟单击 Shift')
        time.sleep(0.12)
    print('结束。若恒 ALPHANUMERIC / NULL / ERR 且 Shift 无变化 => IMM 层也读不到豆包状态')
    return 0


if __name__ == '__main__':
    sys.exit(main())
