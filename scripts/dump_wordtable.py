# -*- coding: utf-8 -*-
"""从 ImeService 进程内存提取 词表(索引→词)。锚点: 1111=姨妈 9806=痛 20006=女 28760=头"""
import ctypes, json, sys, time
from ctypes import wintypes

PID = int(sys.argv[1]) if len(sys.argv) > 1 else None
OUT = r'E:\CCSpace\tmp\word_table.json'

PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
MEM_COMMIT = 0x1000
READABLE = {0x02, 0x04, 0x20, 0x40, 0x08}   # READONLY, READWRITE, EXECUTE_READ, EXECUTE_READWRITE, WRITECOPY

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.OpenProcess.restype = ctypes.c_size_t
k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k32.ReadProcessMemory.argtypes = [ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.ReadProcessMemory.restype = wintypes.BOOL
k32.VirtualQueryEx.argtypes = [ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
k32.VirtualQueryEx.restype = ctypes.c_size_t


class MBI(ctypes.Structure):
    _fields_ = [('BaseAddress', ctypes.c_size_t), ('AllocationBase', ctypes.c_size_t),
                ('AllocationProtect', wintypes.DWORD), ('RegionSize', ctypes.c_size_t),
                ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]


def find_pid():
    # 用 toolhelp 快照找 ImeService
    TH32CS_SNAPPROCESS = 0x2

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('cntUsage', wintypes.DWORD),
                    ('th32ProcessID', wintypes.DWORD), ('th32DefaultHeapID', ctypes.POINTER(wintypes.ULONG)),
                    ('th32ModuleID', wintypes.DWORD), ('cntThreads', wintypes.DWORD),
                    ('th32ParentProcessID', wintypes.DWORD), ('pcPriClassBase', ctypes.c_ssize_t),
                    ('dwFlags', wintypes.DWORD), ('szExeFile', ctypes.c_wchar * 260)]
    k32.CreateToolhelp32Snapshot.restype = ctypes.c_size_t
    k32.Process32FirstW.argtypes = [ctypes.c_size_t, ctypes.POINTER(PROCESSENTRY32W)]
    k32.Process32NextW.argtypes = [ctypes.c_size_t, ctypes.POINTER(PROCESSENTRY32W)]
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    e = PROCESSENTRY32W(); e.dwSize = ctypes.sizeof(e)
    pids = []
    if k32.Process32FirstW(snap, ctypes.byref(e)):
        while True:
            if e.szExeFile == 'ImeService.exe':
                pids.append(e.th32ProcessID)
            if not k32.Process32NextW(snap, ctypes.byref(e)):
                break
    kernel32_ = ctypes.windll.kernel32
    ctypes.windll.kernel32.CloseHandle(snap)
    return pids


if PID is None:
    pids = find_pid()
    if not pids:
        print('未找到 ImeService.exe'); sys.exit(1)
    PID = pids[0]
print('目标 ImeService pid=', PID)

h = k32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, PID)
if not h:
    print('OpenProcess 失败 err=', ctypes.get_last_error()); sys.exit(1)

# 1. 枚举可读区域
regions = []
addr = 0
MAXADDR = 0x7FFFFFFEFFFF
mbi = MBI()
while addr < MAXADDR:
    r = k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi))
    if r == 0:
        addr += 0x1000
        continue
    if (mbi.State & MEM_COMMIT) and (mbi.Protect & 0xFF) in READABLE and mbi.RegionSize > 0:
        regions.append((mbi.BaseAddress, mbi.RegionSize))
    addr = mbi.BaseAddress + mbi.RegionSize
total = sum(sz for _, sz in regions)
print(f'可读区域 {len(regions)} 个, 共 {total/1048576:.1f} MB')

# 2. 分块读入并搜索锚点 (姨妈 E359 8859 / 痛 DB75 / 女 7359 / 头 3459)
NEED = {
    '姨妈GBK': bytes([0xD2, 0xCC, 0xC2, 0xE8]),
    '姨GBK': bytes([0xD2, 0xCC]),
    '妈GBK': bytes([0xC2, 0xE8]),
    '姨妈UTF8': bytes([0xE5, 0xA7, 0xA8, 0xE5, 0xA6, 0x88]),
    '姨妈UTF16BE': bytes([0x59, 0xE3, 0x59, 0x88]),
    '立GBK': bytes([0xC1, 0xA2]),
}
hits = {k: [] for k in NEED}
CHUNK = 4 * 1024 * 1024
read_bytes = 0
t0 = time.time()
for base, size in regions:
    off = 0
    while off < size:
        n = min(CHUNK, size - off)
        buf = (ctypes.c_ubyte * n)()
        got = ctypes.c_size_t(0)
        if not k32.ReadProcessMemory(h, ctypes.c_void_p(base + off), buf, n, ctypes.byref(got)):
            break
        data = bytes(bytearray(buf)[:got.value])
        for w, nd in NEED.items():
            start = 0
            while True:
                i = data.find(nd, start)
                if i < 0:
                    break
                hits[w].append(base + off + i)
                start = i + 2
        read_bytes += got.value
        off += n
print(f'扫描 {read_bytes/1048576:.1f} MB 用时 {time.time()-t0:.0f}s')
for w, lst in hits.items():
    print(f'  {w}: {len(lst)} 处')

# 3. 检查 UTF-8 唯一命中处的上下文
hits_utf8 = hits['姨妈UTF8']
print('姨妈UTF8 命中:', [hex(a) for a in hits_utf8])
if hits_utf8:
    a = hits_utf8[0]
    buf = (ctypes.c_ubyte * 2048)()
    got = ctypes.c_size_t(0)
    start = max(0, a - 1024)
    k32.ReadProcessMemory(h, ctypes.c_void_p(start), buf, 2048, ctypes.byref(got))
    raw = bytes(bytearray(buf)[:got.value])
    off = a - start
    txt = raw.decode('utf-8', errors='replace')
    print('=== 上下文(UTF-8解码) ===')
    print(txt.replace('\x00', '␀'))
    print('=== hex(命中±64) ===')
    import binascii
    print(binascii.hexlify(raw[off-64:off+64]).decode())
    # 其他词的 UTF-8 位置
    for w, ub in [('痛', bytes([0xE7, 0x97, 0x9B])), ('女', bytes([0xE5, 0xA5, 0xB3])),
                  ('头', bytes([0xE5, 0xA4, 0xB4])), ('立', bytes([0xE7, 0xAB, 0x8B]))]:
        addr2 = a + ( {'痛': 9806, '女': 20006, '头': 28760, '立': 4}[w] - 1111 ) * 3  # 试探: 每索引3字节?
        print(f'{w} 若线性3字节应在 {hex(addr2)}: ', end='')
        buf2 = (ctypes.c_ubyte * 8)()
        g2 = ctypes.c_size_t(0)
        k32.ReadProcessMemory(h, ctypes.c_void_p(addr2), buf2, 8, ctypes.byref(g2))
        print(bytes(bytearray(buf2)[:g2.value]).hex())

