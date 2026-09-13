# -*- coding: utf-8 -*-
"""全内存中文密度扫描: 找 ImeService 里的 字符表/词表 密集区"""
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

results = []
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
        # UTF-16LE CJK 密度: 每 2 字节取高位字节判断 0x4E-0x9F
        total = len(data) // 32
        cjk = 0
        for i in range(1, total * 32, 32):
            if 0x4E <= data[i] <= 0x9F:
                cjk += 1
        dens16 = cjk / max(1, total)
        # UTF-8 CJK 密度: 3 字节组首字节 E4-E9
        tot8 = len(data) // 48
        c8 = 0
        for i in range(0, tot8 * 48, 48):
            if 0xE4 <= data[i] <= 0xE9:
                c8 += 1
        dens8 = c8 / max(1, tot8)
        if dens16 > 0.5 or dens8 > 0.5:
            results.append((max(dens16, dens8), base + off, got.value, dens16, dens8))
        off += n

results.sort(reverse=True)
print(f'扫描用时 {time.time()-t0:.0f}s, 高密度区块 {len(results)} 个:')
for d, base, n, d16, d8 in results[:15]:
    print(f'  {hex(base)} +{n/1024:.0f}KB  utf16密度={d16:.0%} utf8密度={d8:.0%}')
