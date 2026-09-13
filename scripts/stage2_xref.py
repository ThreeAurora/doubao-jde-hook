# -*- coding: utf-8 -*-
"""stage2: 手工解析 .pdata 函数表 + 扫描代码对 wubi86_sys.dat 等字符串的 RIP 相对引用。"""
import pefile, struct, re, json, bisect

EXE = r"C:\Program Files\DoubaoIME\versions\v0.9.0.0\ImeService.exe"
data = open(EXE, "rb").read()
pe = pefile.PE(EXE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase

# 节区（来自 stage1 实测）
TEXT = {"va": 0x140001000, "vsize": 0xFEAC74, "raw": 0x400, "rsize": 0xFEAE00}
PDATA = {"va": 0x141648000, "vsize": 0xB58B4, "raw": 0x1628800}
RDATA = {"va": 0x140FEC000, "vsize": 0x611226, "raw": 0xFEB200, "rsize": 0x611400}

def off2va(off):
    for sec in (TEXT, RDATA, PDATA):
        if sec["raw"] <= off < sec["raw"] + sec["rsize"]:
            return sec["va"] + (off - sec["raw"])
    return None

# ---- 1) .pdata → 函数边界表 ----
funcs = []
p = PDATA["raw"]
for i in range(0, PDATA["vsize"] - 11, 12):
    b, e, u = struct.unpack_from("<III", data, p + i)
    if b == 0 and e == 0:
        continue
    funcs.append((base + b, base + e))
funcs.sort()
fstarts = [f[0] for f in funcs]
print(f"[*] .pdata functions: {len(funcs)}")

def func_of(va):
    i = bisect.bisect_right(fstarts, va) - 1
    if i >= 0 and funcs[i][0] <= va < funcs[i][1]:
        return funcs[i]
    return None

# ---- 2) 目标字符串 VA 集合（区间匹配，容忍引用落在字符串中间） ----
targets = []  # (va_start, va_end, label)
def add_str(s, label):
    for m in re.finditer(re.escape(s), data):
        va = off2va(m.start())
        if va:
            targets.append((va, va + len(s), label))

add_str(b"wubi86_sys.dat\x00", "wubi86_sys.dat")
add_str(b"wubi86_usr.dat\x00", "wubi86_usr.dat")
add_str(b"wubi98_sys.dat\x00", "wubi98_sys.dat")
add_str(b"WubiSysDict::PrefixSearch is not loaded", "str_prefixsearch_not_loaded")
add_str(b"sys_wubi_dict.cpp", "src_sys_wubi_dict.cpp")
print(f"[*] target intervals: {len(targets)}")

# ---- 3) 顺带看 wubi::Engine 相关符号字符串 ----
for m in list(re.finditer(rb"wubi::Engine[::A-Za-z]*", data))[:40]:
    va = off2va(m.start())
    print(f"    sym {data[m.start():m.end()].decode()} @{va:#x}")

# ---- 4) 扫描 .text 的 lea r64,[rip+disp32]（48 8D /r, mod=00 rm=101）与 mov r64,imm64 引用 ----
xrefs = []  # (insn_va, target_va, label)
t0 = TEXT["raw"]; t1 = t0 + TEXT["rsize"]
# 用正则一次性找候选 48 8D ??（快）
for m in re.finditer(rb"\x48\x8d.", data[t0:t1]):
    i = t0 + m.start()
    modrm = data[i + 2]
    if (modrm & 0xC7) != 0x05:
        continue
    disp = struct.unpack_from("<i", data, i + 3)[0]
    insn_va = TEXT["va"] + (i - t0)
    target = insn_va + 7 + disp
    for (s, e, label) in targets:
        if s <= target <= e:
            xrefs.append((insn_va, target, label))
            break

# mov r64, imm64 绝对地址引用（指针表/立即数）
for (s, e, label) in targets:
    pat = struct.pack("<Q", s)
    for m in re.finditer(re.escape(pat), data):
        va = off2va(m.start())
        if va:
            xrefs.append((va, s, label + " (abs)"))

print(f"\n[=] xrefs found: {len(xrefs)}")
by_func = {}
for insn_va, target, label in xrefs:
    f = func_of(insn_va)
    key = f if f else ("?", "?")
    by_func.setdefault(key, []).append((insn_va, target, label))

for (fb, fe), refs in sorted(by_func.items(), key=lambda kv: kv[0][0] if kv[0][0] != "?" else 0):
    if fb == "?":
        print(f"\n  [func UNKNOWN]")
    else:
        print(f"\n  func {fb:#x} - {fe:#x} (size {fe-fb:#x})  refs={len(refs)}")
    for insn_va, target, label in refs[:12]:
        print(f"      {insn_va:#x} -> {target:#x} [{label}]")

json.dump({"funcs": funcs, "xrefs": xrefs},
          open(r"E:\CCSpace\projects\2026\09\豆包五笔词表逆向\scripts\stage2_result.json", "w"))
print("\n[+] saved stage2_result.json")
