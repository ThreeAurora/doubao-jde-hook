# -*- coding: utf-8 -*-
"""stage3b: 找出引用 wubi::Engine::* 符号串的函数 = wubi 模板实例。"""
import struct, re, json

EXE = r"C:\Program Files\DoubaoIME\versions\v0.9.0.0\ImeService.exe"
data = open(EXE, "rb").read()
TEXT = {"va": 0x140001000, "vsize": 0xFEAC74, "raw": 0x400, "rsize": 0xFEAE00}
RDATA = {"va": 0x140FEC000, "vsize": 0x611226, "raw": 0xFEB200, "rsize": 0x611400}

def va2off(va):
    for sec in (TEXT, RDATA):
        if sec["va"] <= va < sec["va"] + sec["vsize"]:
            return sec["raw"] + (va - sec["va"])
    return None

# wubi 符号字符串 VA（stage2 实测）
wubi_syms = {
    0x141255325: "wubi::Engine::LoadSysDict",
    0x14125547d: "wubi::Engine::LoadUsrDict",
    0x141255585: "wubi::Engine::Commit",
    0x1412555fd: "wubi::Engine::Set",
}
# 每个符号的区间（读出实际长度）
def cstr_len(va):
    off = va2off(va)
    return data.find(b"\x00", off) - off

t0 = TEXT["raw"]; t1 = t0 + TEXT["rsize"]
regions = [(va, va + cstr_len(va), name) for va, name in wubi_syms.items()]

# 扫全部 lea r64/r32,[rip+disp32]：48 8D / 4C 8D / 8D 05(lea r32) 等
# 覆盖常见 REX 前缀: 48, 4C, 44, 49...
hits = {}
for m in re.finditer(rb"[\x44\x48\x49\x4c]\x8d.", data[t0:t1]):
    i = t0 + m.start()
    modrm = data[i + 2]
    if (modrm & 0xC7) != 0x05:
        continue
    disp = struct.unpack_from("<i", data, i + 3)[0]
    insn_va = TEXT["va"] + (i - t0)
    target = insn_va + 7 + disp
    for (s, e, name) in regions:
        if s <= target <= e:
            hits.setdefault(insn_va, name)

print("[=] 引用 wubi::Engine::* 符号的指令：")
for insn_va, name in sorted(hits.items()):
    print(f"    {insn_va:#x} -> {name}")

json.dump(hits, open(r"E:\CCSpace\projects\2026\09\豆包五笔词表逆向\scripts\stage3b_hits.json", "w"))
