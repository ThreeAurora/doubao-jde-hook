# -*- coding: utf-8 -*-
"""追击: ①ImeService 内存中 单字'姨'UTF-8 出现位置; ②24个词库包文件中搜'姨妈'各种编码"""
import ctypes, os, time
from ctypes import wintypes

PID = 7116
k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.OpenProcess.restype = ctypes.c_size_t
k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k32.ReadProcessMemory.argtypes = [ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.VirtualQueryEx.argtypes = [ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
k32.VirtualQueryEx.restype = ctypes.c_size_t


class MBI(ctypes.Structure):
    _fields_ = [('BaseAddress', ctypes.c_size_t), ('AllocationBase', ctypes.c_size_t),
                ('AllocationProtect', wintypes.DWORD), ('RegionSize', ctypes.c_size_t),
                ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]


h = k32.OpenProcess(0x0410, False, PID)

# ① 内存: 单字 姨 UTF-8 (E5A7A8)
needle = bytes([0xE5, 0xA7, 0xA8])
hits = []
addr = 0
mbi = MBI()
regions = []
while addr < 0x7FFFFFFEFFFF:
    if k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
        addr += 0x1000
        continue
    if (mbi.State & 0x1000) and (mbi.Protect & 0xFF) in {0x02, 0x04, 0x08, 0x20, 0x40}:
        regions.append((mbi.BaseAddress, mbi.RegionSize))
    addr = mbi.BaseAddress + mbi.RegionSize
for base, size in regions:
    off = 0
    while off < size:
        n = min(4 * 1024 * 1024, size - off)
        buf = (ctypes.c_ubyte * n)()
        got = ctypes.c_size_t(0)
        if not k32.ReadProcessMemory(h, ctypes.c_void_p(base + off), buf, n, ctypes.byref(got)):
            break
        data = bytes(bytearray(buf)[:got.value])
        start = 0
        while True:
            i = data.find(needle, start)
            if i < 0:
                break
            hits.append(base + off + i)
            start = i + 3
        off += n
print(f'① 内存中 姨(UTF-8) 出现 {len(hits)} 次')
for a in hits[:6]:
    buf = (ctypes.c_ubyte * 48)()
    g = ctypes.c_size_t(0)
    k32.ReadProcessMemory(h, ctypes.c_void_p(a - 8), buf, 48, ctypes.byref(g))
    raw = bytes(bytearray(buf)[:g.value])
    print(' ', hex(a), 'ctx:', raw.decode('utf-8', errors='replace').replace('\x00', '␀')[:60])

# ② 词库包文件: 搜 姨妈 各编码
d = r'C:\Program Files\DoubaoIME\files\data\dict'
needles = {'GBK': bytes([0xD2, 0xCC, 0xC2, 0xE8]),
           'UTF8': bytes([0xE5, 0xA7, 0xA8, 0xE5, 0xA6, 0x88]),
           'UTF16LE': bytes([0xE3, 0x59, 0x88, 0x59]),
           'UTF16BE': bytes([0x59, 0xE3, 0x59, 0x88])}
print('② 词库包扫描:')
for f in sorted(os.listdir(d)):
    p = os.path.join(d, f)
    if not os.path.isfile(p):
        continue
    data = open(p, 'rb').read()
    for en, nd in needles.items():
        c = data.count(nd)
        if c:
            # 找第一处上下文
            i = data.find(nd)
            ctx = data[max(0, i-16):i+20]
            print(f'  {f} [{en}] ×{c} @第一处{i}: {ctx.hex()}')
