# -*- coding: utf-8 -*-
"""stage3: 对候选 LoadSysDict 函数，扫体内全部 rip 引用，还原目标字符串以确认身份。"""
import struct, re, json

EXE = r"C:\Program Files\DoubaoIME\versions\v0.9.0.0\ImeService.exe"
data = open(EXE, "rb").read()
base = 0x140000000
TEXT = {"va": 0x140001000, "vsize": 0xFEAC74, "raw": 0x400, "rsize": 0xFEAE00}
RDATA = {"va": 0x140FEC000, "vsize": 0x611226, "raw": 0xFEB200, "rsize": 0x611400}

def va2off(va):
    for sec in (TEXT, RDATA):
        if sec["va"] <= va < sec["va"] + sec["vsize"]:
            return sec["raw"] + (va - sec["va"])
    return None

def read_cstr(va, maxlen=160):
    off = va2off(va)
    if off is None:
        return None
    e = data.find(b"\x00", off, off + maxlen)
    if e < 0:
        return None
    raw = data[off:e]
    try:
        s = raw.decode("utf-8")
        if all(32 <= ord(c) < 127 or ord(c) > 0x2E00 for c in s):
            return s
        return None
    except UnicodeDecodeError:
        return None

def scan_func_xrefs(fb, fe):
    """扫函数字节里的 lea r64,[rip+disp32] 与 lea r32,[rip+disp32]。"""
    out = []
    t0 = va2off(fb)
    chunk = data[t0:t0 + (fe - fb)]
    for m in re.finditer(rb"\x48\x8d.", chunk):
        i = m.start()
        if (chunk[i + 2] & 0xC7) != 0x05:
            continue
        disp = struct.unpack_from("<i", chunk, i + 3)[0]
        insn_va = fb + i
        out.append((insn_va, insn_va + 7 + disp))
    return out

# 所有引用过 wubi86_sys.dat 的候选函数（来自 stage2）
cands = [
    0x14065ae90, 0x14065bee0, 0x14065db50, 0x14065ef70, 0x1406602f0,
    0x140661310, 0x140662360, 0x1406649f0, 0x140665a00, 0x140666bf0,
    0x140668090, 0x14066ee00, 0x14066fca0, 0x140670b10, 0x140673740,
]

WUBI_MARKERS = ("wubi", "Wubi")
for fb in cands:
    fe = fb + 0xCB5
    strs = []
    for insn_va, tgt in scan_func_xrefs(fb, fe):
        s = read_cstr(tgt)
        if s and len(s) >= 4:
            strs.append((insn_va, tgt, s))
    is_wubi = any(any(mk in s for mk in WUBI_MARKERS) for _, _, s in strs)
    # 只打印有 wubi 痕迹或含 LoadSysDict/Dict 字样的
    interesting = [(a, t, s) for a, t, s in strs if ("wubi" in s.lower() or "sys.dat" in s or "usr.dat" in s or "Engine" in s or ".cpp" in s)]
    print(f"\n=== func {fb:#x}-{fe:#x} {'<< WUBI' if is_wubi else ''} strings={len(strs)}")
    for a, t, s in interesting[:14]:
        print(f"    {a:#x} -> {t:#x} : {s[:100]}")
