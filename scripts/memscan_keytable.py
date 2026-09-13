# -*- coding: utf-8 -*-
"""内存三锚点扫描：定位 wubi 键数组（条目号→码点）"""
import ctypes, ctypes.wintypes as wt, struct, sys

PID = 7116
k32 = ctypes.WinDLL("kernel32", use_last_error=True)

PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
h = k32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, PID)
if not h:
    print("OpenProcess fail", ctypes.get_last_error()); sys.exit(1)

class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_size_t), ("AllocationBase", ctypes.c_size_t),
                ("AllocationProtect", wt.DWORD), ("RegionSize", ctypes.c_size_t),
                ("State", wt.DWORD), ("Protect", wt.DWORD), ("Type", wt.DWORD)]

MemInfo = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                             ctypes.POINTER(MBI), ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t))()
k32.VirtualQueryEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]
k32.ReadProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]

# 锚点（编码表条目号 → 期望码点）
I_GONG, I_MU, I_ZI = 1274, 20385, 11940
patterns = {
    "GBK":    (0xB9A4, 0xC4BF, 0xD7D3),
    "Unicode": (0x5DE5, 0x76EE, 0x5B50),
}

CHUNK = 4 << 20
addr = 0
regions = 0
found = []
total_read = 0
buf = ctypes.create_string_buffer(CHUNK)
while addr < 0x7FFFFFFFFFFF:
    mbi = MBI()
    if not k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
        break
    size = mbi.RegionSize
    if mbi.State == 0x1000 and mbi.Protect in (0x02, 0x04, 0x20, 0x40) and size >= 129400:  # MEM_COMMIT, readable
        regions += 1
        base = mbi.BaseAddress
        off = 0
        while off < size:
            n = min(CHUNK, size - off)
            got = ctypes.c_size_t(0)
            if not k32.ReadProcessMemory(h, ctypes.c_void_p(base + off), buf, n, ctypes.byref(got)) or got.value == 0:
                break
            blob = buf.raw[:got.value]
            total_read += got.value
            for pname, (g, m, z) in patterns.items():
                pat = struct.pack("<H", g)
                start = 0
                while True:
                    i = blob.find(pat, start)
                    if i < 0:
                        break
                    start = i + 1
                    # p = 基址候选，使 blob 偏移 i = p + I_GONG*4 的低16位处
                    p_off = i - I_GONG * 4
                    if p_off < 0 or p_off + I_MU * 4 + 4 > len(blob):
                        continue
                    v1 = struct.unpack_from("<H", blob, p_off + I_MU * 4)[0]
                    if v1 != m:
                        continue
                    v2 = struct.unpack_from("<H", blob, p_off + I_ZI * 4)[0]
                    if v2 != z:
                        continue
                    found.append((pname, base + p_off))
            off += n - (1 << 20) if n > (1 << 20) else n  # 重叠步进留锚点余量
            if off < 0:
                off = 0
    addr = mbi.BaseAddress + size
    if mbi.BaseAddress + size <= addr - size:  # 防死循环
        break
    if addr <= mbi.BaseAddress:
        addr = mbi.BaseAddress + max(size, 0x1000)

print(f"regions={regions} read={total_read:,}B")
print(f"键数组锚点命中: {len(found)}")
for pname, p in found[:10]:
    print(f"  [{pname}] @{p:#x}")
    # dump 键数组样本
    got = ctypes.c_size_t(0)
    out = ctypes.create_string_buffer(64)
    for t, label in [(I_GONG, "工aaaa"), (I_MU, "目hhhh"), (I_ZI, "子bbbb")]:
        k32.ReadProcessMemory(h, ctypes.c_void_p(p + t * 4), out, 8, ctypes.byref(got))
        v = struct.unpack("<II", out.raw[:8])
        print(f"      [{t}]({label}) = {v[0]:#010x} (低16: {v[0]&0xFFFF:#06x} = {chr(v[0]&0xFFFF) if 0x3400<=(v[0]&0xFFFF)<0x10000 else '?'})")
k32.CloseHandle(h)
