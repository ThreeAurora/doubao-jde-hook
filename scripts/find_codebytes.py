# -*- coding: utf-8 -*-
"""搜编码字节序列 7A7A1AD8(vvuc=姨妈) / 7A7A1A38(vvud=痛) 等的内存条目"""
import ctypes, time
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
probes = {
    'vvuc(姨妈)': bytes([0x7A, 0x7A, 0x1A, 0xD8]),
    'vvud(痛)': bytes([0x7A, 0x7A, 0x1A, 0x38]),
    'vvue(女)': bytes([0x7A, 0x7A, 0x1A, 0x18]),
    'vvuf(头)': bytes([0x7A, 0x7A, 0x1A, 0x78]),
}
regions = []
addr = 0
mbi = MBI()
while addr < 0x7FFFFFFEFFFF:
    if k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
        addr += 0x1000
        continue
    if (mbi.State & 0x1000) and (mbi.Protect & 0xFF) in {0x02, 0x04, 0x08, 0x20, 0x40}:
        regions.append((mbi.BaseAddress, mbi.RegionSize))
    addr = mbi.BaseAddress + mbi.RegionSize

found = {}
t0 = time.time()
for base, size in regions:
    off = 0
    while off < size:
        n = min(4 * 1024 * 1024, size - off)
        buf = (ctypes.c_ubyte * n)()
        got = ctypes.c_size_t(0)
        if not k32.ReadProcessMemory(h, ctypes.c_void_p(base + off), buf, n, ctypes.byref(got)):
            break
        data = bytes(bytearray(buf)[:got.value])
        for name, nd in probes.items():
            p = 0
            while True:
                i = data.find(nd, p)
                if i < 0:
                    break
                a = base + off + i
                found.setdefault(name, []).append(a)
                p = i + 1
        off += n

print(f'用时 {time.time()-t0:.0f}s')
for name, lst in found.items():
    print(f'{name}: {len(lst)} 处 -> {[hex(x) for x in lst[:8]]}')

# 对每个命中 dump 前后 48 字节
for name, lst in found.items():
    for a in lst[:3]:
        buf = (ctypes.c_ubyte * 96)()
        g = ctypes.c_size_t(0)
        k32.ReadProcessMemory(h, ctypes.c_void_p(a - 32), buf, 96, ctypes.byref(g))
        raw = bytes(bytearray(buf)[:g.value])
        print(f'--- {name} @ {hex(a)}')
        print('   hex:', raw.hex())
        try:
            print('   utf8:', raw.decode('utf-8', errors='replace').replace('\x00', '␀'))
        except Exception:
            pass
