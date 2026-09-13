# -*- coding: utf-8 -*-
"""stage4: 反汇编候选 LoadSysDict 模板函数 + RTTI 链解析 UsrWubiDict/WubiSysDict vtable。"""
import struct, re, json, sys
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

def read_cstr(va, maxlen=120):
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

def off2va_of(off):
    for sec in SECS:
        if sec["raw"] <= off < sec["raw"] + sec["rsize"]:
            return sec["va"] + (off - sec["raw"])
    return None

# .pdata 函数表
PDATA_RAW = 0x1628800; PDATA_VSIZE = 0xB58B4
funcs = []
for i in range(0, PDATA_VSIZE - 11, 12):
    b, e, u = struct.unpack_from("<III", data, PDATA_RAW + i)
    if b or e:
        funcs.append((base + b, base + e))
funcs.sort()
import bisect
fstarts = [f[0] for f in funcs]
def func_of(va):
    i = bisect.bisect_right(fstarts, va) - 1
    if i >= 0 and funcs[i][0] <= va < funcs[i][1]:
        return funcs[i]
    return None

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = False

def dump_func(fb, fe, out, max_insns=100000):
    off = va2off(fb)
    code = data[off:off + (fe - fb)]
    n = 0
    for insn in md.disasm(code, fb):
        line = f"  {insn.address:#x}  {insn.mnemonic:<8} {insn.op_str}"
        # call/jmp 目标注解
        if insn.mnemonic in ("call", "jmp") and insn.op_str.startswith("0x"):
            tgt = int(insn.op_str, 16)
            f = func_of(tgt)
            cs = read_cstr(tgt)
            if cs:
                line += f"   ; str: {cs[:60]!r}"
            elif f:
                line += f"   ; func {tgt:#x} size={f[1]-f[0]:#x}"
        # rip 相对注解
        if "rip" in insn.op_str:
            m = re.search(r"rip ([+-]) (0x[0-9a-f]+)", insn.op_str)
            if m:
                disp = int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
                tgt = insn.address + insn.size + disp
                cs = read_cstr(tgt)
                sn = sec_of(tgt)
                if cs:
                    line += f"   ; [{tgt:#x} {sn}] {cs[:70]!r}"
                else:
                    q = data[va2off(tgt):va2off(tgt) + 16] if va2off(tgt) else b""
                    line += f"   ; [{tgt:#x} {sn}] {q.hex(' ')}"
        out.append(line)
        n += 1
        if n >= max_insns:
            break

# ============ A) RTTI 链 ============
def rtti_chain(class_fullname, out):
    out.append(f"\n######## RTTI for {class_fullname} ########")
    # 1) 找精确完整类型名
    pat = class_fullname.encode()
    for m in re.finditer(re.escape(pat), data):
        name_off = m.start()
        td_va = None
        for sec in (RDATA, DATA_S):
            if sec["raw"] <= name_off < sec["raw"] + sec["rsize"]:
                name_va = sec["va"] + (name_off - sec["raw"])
                td_va = name_va - 0x10  # TypeDescriptor: pVFTable+spare 后是名字
        if td_va is None:
            continue
        nm = data[name_off:data.find(b"\x00", name_off)].decode(errors="replace")
        out.append(f"  TypeDescriptor {td_va:#x} name={nm}")
        # 2) COL: .rdata 中 DWORD RVA == td_va-base 在偏移+0xC 处（signature=1）
        td_rva = td_va - base
        cols = []
        for m2 in re.finditer(re.escape(struct.pack("<I", td_rva)), data[RDATA["raw"]:RDATA["raw"] + RDATA["rsize"]]):
            co = RDATA["raw"] + m2.start()
            col_va = RDATA["va"] + m2.start()
            # col 起始 = co - 0xC；检查 signature
            if co - RDATA["raw"] < 0xC:
                continue
            sig, off2, cd, td2, cd2, self_rva = struct.unpack_from("<IIIIII", data, co - 0xC)
            if sig == 1 and td2 == td_rva:
                cols.append(col_va - 0xC)
        out.append(f"    COLs: {[hex(c) for c in cols]}")
        # 3) vftable[-1] == COL VA（8字节指针，任意节）
        vfts = []
        for col in cols:
            pat8 = struct.pack("<Q", col)
            for m3 in re.finditer(re.escape(pat8), data):
                v = off2va_of(m3.start() + 8)
                if v and v not in vfts:
                    vfts.append(v)
        out.append(f"    vftables: {[hex(v) for v in vfts]}")
        # 4) dump vtable 槽
        for vft in vfts:
            off = va2off(vft)
            if off is None:
                continue
            out.append(f"    vtable {vft:#x}:")
            for k in range(20):
                fp = struct.unpack_from("<Q", data, off + 8 * k)[0]
                if not (base <= fp < base + 0x1800000):
                    break
                f = func_of(fp)
                sz = f"{f[1]-f[0]:#x}" if f else "?"
                out.append(f"      [{k}] {fp:#x} size={sz}")

log = []
# 先探测实际完整 RTTI 名
for kw in (b"UsrWubiDict", b"WubiSysDict"):
    names = set()
    for m in re.finditer(rb"\.\?AV[A-Za-z0-9_@]*" + kw + rb"[A-Za-z0-9_@]*", data):
        names.add(m.group().decode())
    print(f"[*] RTTI names containing {kw.decode()}: {names}")
    for nm in names:
        rtti_chain(nm, log)
print("\n".join(log[:150]))

# ============ B) 反汇编模板函数 0x14065ae90 ============
out = []
out.append("\n######## disasm 0x14065ae90 - 0x14065bb45 ########")
dump_func(0x14065ae90, 0x14065bb45, out)
with open(r"E:\CCSpace\projects\2026\09\豆包五笔词表逆向\scripts\stage4_disasm_LoadSysDictTpl.txt", "w", encoding="utf-8") as f:
    f.write("\n".join(out))
print(f"\n[+] disasm written, {len(out)} lines")
print("\n".join(out[:1]))
