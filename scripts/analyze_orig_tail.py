# -*- coding: utf-8 -*-
"""原包「槽位表尾部」结构分析 v2
================================================================
v1 结论（已被本脚本修正）：0x15EC08 - 0x25 = 1436643，除以 9 整除 = 159627 条。
=> 槽位表恰好铺满到内层块，没有独立的"尾表区段"。
   （交接文档说的"尾部字母偏移表 20 项"如果存在，它就是槽位表最后的若干条）

本脚本：从 0x25 严格按 9B 解析，统计 letter 分布 + 打印最后 40 条。

用法: python analyze_orig_tail.py [包路径]
"""
import struct
import sys
from collections import Counter

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

PATH = sys.argv[1] if len(sys.argv) > 1 else \
    r'E:\CCSpace\projects\2026\09\豆包五笔词表逆向\backup\642794bb90df.orig'
wb = open(PATH, 'rb').read()
print('包: %s  大小 %d (0x%X)' % (PATH, len(wb), len(wb)))

f18, finner = struct.unpack_from('<I', wb, 0x18)[0], struct.unpack_from('<I', wb, 0x0C)[0]
print('+0x18 = %#x   +0x0C(inner) = %#x   差 %d' % (f18, finner, finner - f18))

SLOT0 = 0x25
N = (finner - SLOT0) // 9
print('槽位表 [0x25, %#x) 共 %d 条（含哨兵），余字节 %d' %
      (finner, N, (finner - SLOT0) % 9))


def slot(i):
    o = SLOT0 + i * 9
    val, pad, cnt = struct.unpack_from('<IBI', wb, o)
    return val & 0xFF, val >> 8, cnt, pad


# 全局 letter 分布
dist = Counter()
for i in range(N):
    L, v1, cnt, pad = slot(i)
    dist[L] += 1
print('\nletter 字段分布（字节值 -> 条数）:')
for L in sorted(dist):
    tag = chr(L) if 97 <= L <= 122 else ('0' if L == 0 else '?')
    print('  %#04x %-3s : %d' % (L, tag, dist[L]))

print('\n最后 40 条槽位明细:')
for i in range(max(0, N - 40), N):
    L, v1, cnt, pad = slot(i)
    tag = chr(L) if 97 <= L <= 122 else ('(0)' if L == 0 else '(?)')
    print('  #%-6d @%#08x letter=%-4s v1=%-7d count=%-8d pad=%d' %
          (i, SLOT0 + i * 9, tag, v1, cnt, pad))

# 最后 40 条若看成"字母偏移表"，看字段是否像 [u32 X][u8 letter][u32 n]
print('\n把最后 30 条按 [u32 X][u8 letter][u32 n] 解读:')
for i in range(max(0, N - 30), N):
    o = SLOT0 + i * 9
    X, letter, nn = struct.unpack_from('<IBI', wb, o)
    print('  #%-6d X=%-10d letter=%-3s n=%-8d  (X/v1 视角: v1=%d count=%d)' %
          (i, X, chr(letter) if 97 <= letter <= 122 else '?', nn, X >> 8, nn))
