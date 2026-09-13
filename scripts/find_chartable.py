# -*- coding: utf-8 -*-
"""三角定位字符表: 立=1086 减=3176 痛=29817 — 找同时满足索引间距的 编码排列"""
import ctypes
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

# 三种编码的 立/减/痛 字节
ENC = {
    'utf8': (bytes([0xE7, 0xAB, 0x8B]), bytes([0xE5, 0x87, 0x8F]), bytes([0xE7, 0x97, 0x9B])),
    'gbk': (bytes([0xC1, 0xA2]), bytes([0xBC, 0xF5]), bytes([0xCD, 0xE0])),
    'utf16le': (bytes([0xCB, 0x7A]), bytes([0x51, 0x8F]), bytes([0x9B, 0xCD])),
    'gb18030': (bytes([0xC1, 0xA2]), bytes([0xBC, 0xF5]), bytes([0xCD, 0xB4])),
}
SLOTS = [2, 3, 4, 6, 8]
I_LI, I_JIAN, I_TONG = 1086, 3176, 29817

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

print('区域', len(regions), '个')
hit_results = []
for ename, (nli, njian, ntong) in ENC.items():
    li_hits, jian_hits, tong_hits = [], [], []
    for base, size in regions:
        off = 0
        while off < size:
            n = min(4 * 1024 * 1024, size - off)
            buf = (ctypes.c_ubyte * n)()
            got = ctypes.c_size_t(0)
            if not k32.ReadProcessMemory(h, ctypes.c_void_p(base + off), buf, n, ctypes.byref(got)):
                break
            data = bytes(bytearray(buf)[:got.value])
            p = 0
            while True:
                i = data.find(nli, p)
                if i < 0:
                    break
                li_hits.append(base + off + i)
                p = i + 1
            p = 0
            while True:
                i = data.find(njian, p)
                if i < 0:
                    break
                jian_hits.append(base + off + i)
                p = i + 1
            p = 0
            while True:
                i = data.find(ntong, p)
                if i < 0:
                    break
                tong_hits.append(base + off + i)
                p = i + 1
            off += n
    jset = set(jian_hits)
    tset = set(tong_hits)
    good = []
    for a in li_hits:
        for s in SLOTS:
            j = a + (I_JIAN - I_LI) * s
            t = a + (I_TONG - I_LI) * s
            if j in jset and t in tset:
                good.append((a, s, ename))
    print(f'{ename}: 立{len(li_hits)} 减{len(jian_hits)} 痛{len(tong_hits)} 命中组合 {len(good)}')
    for a, s, e in good[:10]:
        print(f'   ✓ 字符表: 立@{hex(a)} 槽宽={s} 编码={e}')
        hit_results.append((a, s, e))
if hit_results:
    print('FOUND', hit_results[0])
