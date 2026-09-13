# -*- coding: utf-8 -*-
"""在词表堆副本中定位四锚点, 求固定步长, 倒出全表"""
import ctypes, sys, time
from ctypes import wintypes

PID = 7116
CENTER = 0x7fffcc0bfa74          # 姨妈 UTF-8 命中处
SPAN = 1024 * 1024               # 向前后各扫 1MB
I1, I2, I3, I4 = 1111, 9806, 20006, 28760

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.OpenProcess.restype = ctypes.c_size_t
k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k32.ReadProcessMemory.argtypes = [ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]

h = k32.OpenProcess(0x0410, False, PID)
start = CENTER - SPAN // 2
buf = (ctypes.c_ubyte * SPAN)()
got = ctypes.c_size_t(0)
if not k32.ReadProcessMemory(h, ctypes.c_void_p(start), buf, SPAN, ctypes.byref(got)):
    print('ReadProcessMemory 失败'); sys.exit(1)
data = bytes(bytearray(buf)[:got.value])
print('读取', got.value, '字节 @', hex(start))

def find_all(nd):
    out, p = [], 0
    while True:
        i = data.find(nd, p)
        if i < 0: return out
        out.append(i); p = i + 1

A1 = find_all(bytes([0xE5,0xA7,0xA8,0xE5,0xA6,0x88]))      # 姨妈
A2 = find_all(bytes([0xE7,0x97,0x9B]))                      # 痛
A3 = find_all(bytes([0xE5,0xA5,0xB3]))                      # 女
A4 = find_all(bytes([0xE5,0xA4,0xB4]))                      # 头
print('区域内: 姨妈', A1, ' 痛', len(A2), ' 女', len(A3), ' 头', len(A4))

found = None
for a1 in A1:
    for a2 in A2:
        d = a2 - a1
        if d <= 0 or d % (I2 - I1): continue
        s = d // (I2 - I1)
        if s < 3 or s > 64: continue
        for a3 in A3:
            if (a3 - a1) != (I3 - I1) * s: continue
            for a4 in A4:
                if (a4 - a1) != (I4 - I1) * s: continue
                found = (a1, s); break
            if found: break
        if found: break
    if found: break

if not found:
    print('未命中固定步长 — 打印 姨妈/痛 偏移供分析')
    print('姨妈:', A1, ' 痛样例:', [hex(x) for x in A2[:10]])
    sys.exit(2)

a1, s = found
print(f'✓ 定标成功! 姨妈@{hex(a1)} 步长={s} 字节/词条')
BASE = a1 - I1 * s
print('表基址约:', hex(BASE))

# 倒出全表 0..65535
def word_at(k):
    a = BASE + k * s + (a1 - (BASE + I1 * s))    # 姨妈词起点偏移
    raw = data[a - start: a - start + s]
    end = raw.find(b'\x00')
    if end > 0:
        raw = raw[:end]
    try:
        return raw.decode('utf-8', errors='strict')
    except Exception:
        return None

table = {}
for k in range(0, 65536):
    a = BASE + k * s
    if a < start or a + s > start + len(data):
        continue
    raw = data[a - start: a - start + s]
    end = raw.find(b'\x00')
    if end > 0:
        raw = raw[:end]
    try:
        w = raw.decode('utf-8')
    except Exception:
        continue
    if w and all('\u4e00' <= c <= '\u9fff' for c in w):
        table[k] = w

print(f'倒出词数: {len(table)}')
for k, w in [(I1, '姨妈'), (I2, '痛'), (I3, '女'), (I4, '头'), (4, '立')]:
    got = table.get(k)
    print(f'  验证 [{k}] = {got!r} (期望 {w!r})', '✓' if got == w else '✗(见上)')
import json
json.dump(table, open(r'E:\CCSpace\tmp\word_table.json', 'w', encoding='utf-8'), ensure_ascii=False)
print('样本:', {k: table[k] for k in sorted(table)[:15]})
print('已保存 E:\\CCSpace\\tmp\\word_table.json')
