# -*- coding: utf-8 -*-
"""读字符表副本上下文 + 全扫单字UTF8"""
import ctypes
from ctypes import wintypes

PID = 7116
k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.OpenProcess.restype = ctypes.c_size_t
k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k32.ReadProcessMemory.argtypes = [ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]

h = k32.OpenProcess(0x0410, False, PID)
COPIES = [0x7fffcbe607aa, 0x7fffcc0bfa74, 0x7fffcc775d54]
needle = bytes([0xE5, 0xA7, 0xA8])           # 姨 UTF-8

for c in COPIES:
    buf = (ctypes.c_ubyte * 4096)()
    g = ctypes.c_size_t(0)
    start = c - 2048
    if not k32.ReadProcessMemory(h, ctypes.c_void_p(start), buf, 4096, ctypes.byref(g)):
        print(hex(c), ': 读取失败')
        continue
    raw = bytes(bytearray(buf)[:g.value])
    off = 2048
    print(f'===== 副本 {hex(c)} (±2KB) =====')
    # 按 NUL 分段解码 UTF-8
    segs = raw.split(b'\x00')
    out = []
    for sgm in segs:
        if len(sgm) >= 3:
            try:
                t = sgm.decode('utf-8')
                if t and any('\u4e00' <= ch <= '\u9fff' for ch in t):
                    out.append(t)
            except Exception:
                pass
    print(' | '.join(out)[:600])
    print()
