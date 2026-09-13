# -*- coding: utf-8 -*-
"""stage5: 扫引用 WubiSysDict/UsrWubiDict 日志字符串簇的成员函数。"""
import struct, re, json, bisect

EXE = r"C:\Program Files\DoubaoIME\versions\v0.9.0.0\ImeService.exe"
data = open(EXE, "rb").read()
base = 0x140000000
TEXT = {"va": 0x140001000, "vsize": 0xFEAC74, "raw": 0x400, "rsize": 0xFEAE00}
RDATA = {"va": 0x140FEC000, "vsize": 0x611226, "raw": 0xFEB200, "rsize": 0x611400}

def va2off_r(va):
    if RDATA["va"] <= va < RDATA["va"] + RDATA["vsize"]:
        return RDATA["raw"] + (va - RDATA["va"])
    return None

# .pdata 函数表
PDATA_RAW = 0x1628800; PDATA_VSIZE = 0xB58B4
funcs = []
for i in range(0, PDATA_VSIZE - 11, 12):
    b, e, u = struct.unpack_from("<III", data, PDATA_RAW + i)
    if b or e:
        funcs.append((base + b, base + e))
funcs.sort()
fstarts = [f[0] for f in funcs]
def func_of(va):
    i = bisect.bisect_right(fstarts, va) - 1
    if i >= 0 and funcs[i][0] <= va < funcs[i][1]:
        return funcs[i]
    return None

def read_cstr(va, maxlen=140):
    off = va2off_r(va)
    if off is None:
        return None
    e = data.find(b"\x00", off, off + maxlen)
    if e < 0:
        return None
    try:
        s = data[off:e].decode("utf-8")
        return s if all(32 <= ord(c) < 127 or ord(c) > 0x2E00 for c in s) else None
    except UnicodeDecodeError:
        return None

# WubiSysDict 字符串簇：0x141309b00 - 0x141309d30（stage1 实测 WubiSysDict::PrefixSearch 系列）
# UsrWubiDict 簇：0x14130a39b (UsrWubiDict::Add)
clusters = {
    "WubiSysDict": (0x141309b00, 0x141309d40),
    "UsrWubiDict": (0x14130a380, 0x14130a500),
}
t0 = TEXT["raw"]; t1 = t0 + TEXT["rsize"]
found = {}  # func -> set of strings
for m in re.finditer(rb"[\x44\x48\x49\x4c]\x8d.", data[t0:t1]):
    i = t0 + m.start()
    if (data[i + 2] & 0xC7) != 0x05:
        continue
    disp = struct.unpack_from("<i", data, i + 3)[0]
    insn_va = TEXT["va"] + (i - t0)
    tgt = insn_va + 7 + disp
    for name, (lo, hi) in clusters.items():
        if lo <= tgt <= hi:
            f = func_of(insn_va)
            if f:
                s = read_cstr(tgt)
                found.setdefault(f, set()).add(s or f"[{tgt:#x}]")
            break

print(f"[=] {len(found)} member functions reference the clusters:")
for (fb, fe), strs in sorted(found.items()):
    print(f"\n  func {fb:#x}-{fe:#x} size={fe-fb:#x}")
    for s in sorted(strs)[:10]:
        print(f"      {s[:90]}")
json.dump({f"{a:#x}-{b:#x}": sorted(s) for (a, b), s in found.items()},
          open(r"E:\CCSpace\projects\2026\09\豆包五笔词表逆向\scripts\stage5_result.json", "w"), ensure_ascii=False, indent=1)
print("\n[+] saved stage5_result.json")
