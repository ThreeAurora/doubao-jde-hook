# -*- coding: utf-8 -*-
"""v1.4 包结构对照验证
================================================================
把新包的关键结构指标与原包逐项比对：
  1 槽位表是否 9B 整除铺满到内层块（FIX3 的核心判据）
  2 槽位表末条是否为终止哨兵 [letter=0][v1=越界][count=0]
  3 header 各字段 vs 原包
  4 hi 字段复用率（FIX2 是否生效）
  5 每层 v1 单调性（引擎 0x140D5C610 会检查 jae）

用法: python verify_v14_pack.py
"""
import struct
import sys

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

ORIG = r'E:\CCSpace\projects\2026\09\豆包五笔词表逆向\backup\642794bb90df.orig'
NEWS = [r'E:\CCSpace\projects\2026\09\豆包五笔词表逆向\scripts\new_wubi86_v14a.bin',
        r'E:\CCSpace\projects\2026\09\豆包五笔词表逆向\scripts\new_wubi86_v14b.bin']
SLOT0 = 0x25


def describe(path):
    wb = open(path, 'rb').read()
    print('=' * 76)
    print('%s  (%d B)' % (path.split('\\')[-1], len(wb)))
    hdr = dict(zip(('magic', 'ver', 'f08', 'inner', 'n_refs', 'f14'), struct.unpack_from('<6I', wb, 0)))
    f18, f1c, f20, f24 = struct.unpack_from('<4I', wb, 0x18)
    print('  header: magic=%#x ver=%#x f08=%#x inner=%#x n_refs=%d f14=%#x f18=%#x f1C=%#x f20=%#x f24=%#x'
          % (hdr['magic'], hdr['ver'], hdr['f08'], hdr['inner'], hdr['n_refs'], hdr['f14'], f18, f1c, f20, f24))
    inner = hdr['inner']
    span = inner - SLOT0
    print('  槽位表 [%#x, %#x) 长度 %d  整除9: %s  (共 %d 条)'
          % (SLOT0, inner, span, span % 9 == 0, span // 9))
    N = span // 9
    # 末条
    o = inner - 9
    val, pad, cnt = struct.unpack_from('<IBI', wb, o)
    L, v1 = val & 0xFF, val >> 8
    print('  末条 @%#x: letter=%s v1=%d count=%d pad=%d  -> %s'
          % (o, chr(L) if 97 <= L <= 122 else L, v1, cnt, pad,
             '终止哨兵 ✓' if (L == 0 and cnt == 0) else '不是终止哨兵 ✗'))
    # 内层块
    print('  内层块 24B: %s' % (struct.unpack_from('<6I', wb, inner),))
    # hi 复用率
    node_stream = inner + 0x18
    node_len = struct.unpack_from('<I', wb, inner + 0x14)[0]
    tot = keep = const = 0
    p = node_stream
    ends = node_stream + node_len
    while p < ends:
        ln = struct.unpack_from('<H', wb, p)[0]
        if ln % 8 or ln == 0:
            p += 2
            continue
        for k in range(ln >> 3):
            lo, hi = struct.unpack_from('<II', wb, p + 2 + k * 8)
            if lo == 0xFFFFFFFF or hi == 0:
                continue
            tot += 1
            if hi == 0x11223344:
                const += 1
            else:
                keep += 1
        p += 2 + ln
    print('  节点 hi: 总 %d, 复用原包 %d (%.1f%%), 兜底常数 %d'
          % (tot, keep, 100.0 * keep / max(tot, 1), const))
    # v1 单调性（按层：相邻条目 letter 相同的连续段里 v1 应不减）
    bad = 0
    prev_val = None
    for i in range(N):
        val, pad, cnt = struct.unpack_from('<IBI', wb, SLOT0 + i * 9)
        if prev_val is not None and (val >> 8) < (prev_val >> 8) - 200000:
            bad += 1
        prev_val = val
    print('  全局 v1 大幅回退次数（>200000 视为异常）: %d' % bad)
    return wb


for p in [ORIG] + NEWS:
    describe(p)
