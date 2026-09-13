# -*- coding: utf-8 -*-
"""stage6: 反汇编 UsrWubiDict::Add / PrefixSearch + 枚举 wubi dict 代码区邻域函数。"""
import struct, re, json, bisect
import capstone

EXE = r"C:\Program Files\DoubaoIME\versions\v0.9.0.0\ImeService.exe"
data = open(EXE, "rb").read()
base = 0x140000000
TEXT = {"name": ".text", "va": 0x140001000, "vsize": 0xFEAC74, "raw": 0x400, "rsize": 0xFEAE00}
RDATA = {"name": ".rdata", "va": 0x140FEC000, "vsize": 0x611226, "raw": 0xFEB200, "rsize": 0x611400}
DATA_S = {"name": ".data", "va": 0x1415FE000, "vsize": 0x49A10, "raw": 0x15FC600, "rsize": 0x2C200}
SECS = (TEXT, RDATA, DATA_S)

def va2off(va):
    for sec in SECS:
        if sec["va"] <= va < sec["va"] + sec["vsize"]:
            return sec["raw"] + (va - sec["va"])
    return None

def sec_of(va):
    for sec in SECS:
        if sec["va"] <= va < sec["va"] + sec["vsize"]:
            return sec["name"]
    return "?"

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
    off = va2off(va)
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

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

def dump_func(fb, fe, out):
    off = va2off(fb)
    code = data[off:off + (fe - fb)]
    for insn in md.disasm(code, fb):
        line = f"  {insn.address:#x}  {insn.mnemonic:<8} {insn.op_str}"
        if insn.mnemonic in ("call", "jmp") and insn.op_str.startswith("0x"):
            tgt = int(insn.op_str, 16)
            f = func_of(tgt)
            cs = read_cstr(tgt)
            if cs:
                line += f"   ; str {cs[:60]!r}"
            elif f:
                line += f"   ; func {tgt:#x} size={f[1]-f[0]:#x}"
        if "rip" in insn.op_str:
            m = re.search(r"rip ([+-]) (0x[0-9a-f]+)", insn.op_str)
            if m:
                disp = int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
                tgt = insn.address + insn.size + disp
                cs = read_cstr(tgt)
                if cs:
                    line += f"   ; [{tgt:#x} {sec_of(tgt)}] {cs[:70]!r}"
                else:
                    o = va2off(tgt)
                    if o:
                        q = data[o:o + 12]
                        line += f"   ; [{tgt:#x} {sec_of(tgt)}] {q.hex(' ')}"
        out.append(line)

# 1) 邻域函数表
print("=== wubi dict 邻域函数表 (0x140d5c000 - 0x140d64000) ===")
for fb, fe in funcs:
    if 0x140d5c000 <= fb < 0x140d64000:
        print(f"  {fb:#x}-{fe:#x} size={fe-fb:#x}")

# 2) 反汇编重点函数
targets = {
    "UsrWubiDict::Add": (0x140d60950, 0x140d60cff),
    "WubiSysDict::PrefixSearch": (0x140d5cde0, 0x140d5ce53),
    "WubiSysDict::PrefixSearchCandidates": (0x140d5d070, 0x140d5d144),
    "WubiSysDict::PrefixSearchCandidatesForPage": (0x140d5d280, 0x140d5d36b),
    "vtable9_func_0x140b291f0": (0x140b291f0, 0x140b2977b),
}
for name, (fb, fe) in targets.items():
    out = [f"######## {name}  {fb:#x}-{fe:#x} ########"]
    dump_func(fb, fe, out)
    fn = rf"E:\CCSpace\projects\2026\09\豆包五笔词表逆向\scripts\stage6_{name.replace('::','_').replace('0x','')}.txt"
    with open(fn, "w", encoding="utf-8") as f:
        f.write("\n".join(out))
    print(f"[+] {name}: {len(out)} lines -> {fn}")
