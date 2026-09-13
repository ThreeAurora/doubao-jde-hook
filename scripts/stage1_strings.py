# -*- coding: utf-8 -*-
"""stage1: 解析 ImeService.exe，搜 wubi 相关字符串 VA，提取 .pdata 函数表。"""
import pefile, re, json, sys

EXE = r"C:\Program Files\DoubaoIME\versions\v0.9.0.0\ImeService.exe"

data = open(EXE, "rb").read()
print(f"[*] exe size: {len(data):,} bytes")
pe = pefile.PE(EXE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
print(f"[*] ImageBase: {base:#x}  Machine: {pe.FILE_HEADER.Machine:#x}")

# 节区映射
secs = []
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode(errors="replace")
    secs.append({
        "name": name,
        "va": base + s.VirtualAddress,
        "vsize": s.Misc_VirtualSize,
        "raw": s.PointerToRawData,
        "rsize": s.SizeOfRawData,
        "chars": s.Characteristics,
    })
    print(f"    .{name:<8} va={base+s.VirtualAddress:#x} vsize={s.Misc_VirtualSize:#x} raw={s.PointerToRawData:#x} rsize={s.SizeOfRawData:#x}")

def off2va(off):
    for sec in secs:
        if sec["raw"] <= off < sec["raw"] + sec["rsize"]:
            return sec["va"] + (off - sec["raw"])
    return None

# 1) ASCII 字符串搜索
needles = [
    b"wubi86_sys.dat", b"wubi86_usr.dat",
    b"WubiSysDict", b"UsrWubiDict", b"LoadSysDict", b"LoadUsrDict",
    b"PrefixSearch", b"oime_engine", b"wubi",
]
hits = {}
for nd in needles:
    hits[nd.decode()] = []
    for m in re.finditer(re.escape(nd), data):
        off = m.start()
        va = off2va(off)
        # 上下文
        ctx = data[max(0, off-24):off+len(nd)+24]
        hits[nd.decode()].append({"off": off, "va": va, "ctx": repr(ctx)})
for k, v in hits.items():
    print(f"\n[=] '{k}': {len(v)} hits")
    for h in v[:8]:
        sec_name = "?"
        if h["va"]:
            for sec in secs:
                if sec["va"] <= h["va"] < sec["va"] + sec["vsize"]:
                    sec_name = sec["name"]
        va_s = f"{h['va']:#x}" if h["va"] else "None"
        print(f"    off={h['off']:#x} va={va_s} [{sec_name}] ctx={h['ctx'][:100]}")

# 2) UTF-16LE 宽字符串搜索（wubi 相关）
for nd in ["wubi86_sys", "wubi86_usr", "词库"]:
    w = nd.encode("utf-16-le")
    n = len(re.findall(re.escape(w), data))
    if n:
        print(f"\n[=] utf16 '{nd}': {n} hits")

# 3) .pdata 异常目录 → 全部函数边界
funcs = []
try:
    for item in pe.DIRECTORY_ENTRY_EXCEPTION:
        funcs.append((item.struct.BeginAddress + base, item.struct.EndAddress + base))
    print(f"\n[=] .pdata functions: {len(funcs)}")
except Exception as e:
    print(f"[!] .pdata parse fail: {e}")

# 保存中间结果
out = {
    "imagebase": base,
    "sections": secs,
    "string_hits": {k: v for k, v in hits.items()},
    "funcs": [[a, b] for a, b in funcs],
}
with open(r"E:\CCSpace\projects\2026\09\豆包五笔词表逆向\scripts\stage1_result.json", "w", encoding="utf-8") as f:
    json.dump(out, f, ensure_ascii=False, indent=1)
print("\n[+] saved stage1_result.json")
