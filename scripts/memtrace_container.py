# -*- coding: utf-8 -*-
"""内存追踪：mmap 基址 → 词容器字段 → 词条数组/键数组真实位置"""
import ctypes, ctypes.wintypes as wt, struct, sys

PID = 7116
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
h = k32.OpenProcess(0x0410, False, PID)
assert h, "OpenProcess fail"

class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_size_t), ("AllocationBase", ctypes.c_size_t),
                ("AllocationProtect", wt.DWORD), ("RegionSize", ctypes.c_size_t),
                ("State", wt.DWORD), ("Protect", wt.DWORD), ("Type", wt.DWORD)]

k32.VirtualQueryEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]
k32.ReadProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]

def rpm(addr, size):
    buf = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t(0)
    if k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, size, ctypes.byref(got)) and got.value == size:
        return buf.raw
    return None

# 1) 枚举区域，找 mmap 指纹（文件头 32B）
fingerprint = bytes.fromhex("1979000 007b13401 1c00000008ec1500".replace(" ", ""))
# 精确: 文件头 0-15
fp = open(r"C:\Program Files\DoubaoIME\files\data\dict\642794bb90df", "rb").read(64)

addr = 0
mmaps = []
chunks = []   # (base, bytes) 保存含指纹的
while addr < 0x7FFFFFFFFFFF:
    mbi = MBI()
    if not k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
        break
    size = mbi.RegionSize
    if mbi.State == 0x1000 and mbi.Protect in (0x02, 0x04, 0x20, 0x40):
        base = mbi.BaseAddress
        # 分块读，搜指纹
        off = 0
        CH = 16 << 20
        while off < size:
            n = min(CH, size - off)
            blob = rpm(base + off, n)
            if blob is None:
                break
            i = blob.find(fp[:32])
            if i >= 0:
                mmaps.append((base + off + i, mbi.Type, mbi.Protect))
            off += n
    addr = mbi.BaseAddress + size
    if addr <= mbi.BaseAddress:
        break

print(f"642794bb90df mmap 指纹命中: {[(hex(a), hex(t), hex(p)) for a, t, p in mmaps]}")

if mmaps:
    mm = mmaps[0][0]
    # 校验 mmap 与文件一致（抽 64B）
    mem = rpm(mm, 0x40)
    f = open(r"C:\Program Files\DoubaoIME\files\data\dict\642794bb90df", "rb").read(0x40)
    print(f"mmap@{mm:#x} 前 64B 与文件一致: {mem == f}")

    # 2) 全内存搜指向 mmap+0x2270C8 / +0x15EC20 / +0x1C 的 8 字节指针
    targets = {
        "+0x1C(槽位表)": mm + 0x1C,
        "+0x15EC20(节点流)": mm + 0x15EC20,
        "+0x2270C8(词条?A)": mm + 0x2270C8,
        "+0x2270E0(词条?B)": mm + 0x2270E0,
        "+0x385D04(编码表)": mm + 0x385D04,
        "+0x385CE8(块头)": mm + 0x385CE8,
    }
    ptrs = {k: struct.pack("<Q", v) for k, v in targets.items()}
    hits = {k: [] for k in targets}

    addr = 0
    while addr < 0x7FFFFFFFFFFF:
        mbi = MBI()
        if not k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
            break
        size = mbi.RegionSize
        if mbi.State == 0x1000 and mbi.Protect in (0x02, 0x04, 0x20, 0x40):
            base = mbi.BaseAddress
            off = 0
            CH = 16 << 20
            while off < size:
                n = min(CH, size - off)
                blob = rpm(base + off, n)
                if blob is None:
                    break
                for k, pat in ptrs.items():
                    s = 0
                    while True:
                        i = blob.find(pat, s)
                        if i < 0:
                            break
                        s = i + 1
                        if i % 8 == 0:
                            hits[k].append(base + off + i)
                off += n
        addr = mbi.BaseAddress + size
        if addr <= mbi.BaseAddress:
            break

    for k, hs in hits.items():
        print(f"  指针[{k}] ({targets[k]:#x}): {len(hs)} 处 {[hex(x) for x in hs[:6]]}")

k32.CloseHandle(h)
