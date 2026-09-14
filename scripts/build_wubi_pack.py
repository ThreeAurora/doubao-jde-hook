# -*- coding: utf-8 -*-
"""
build_wubi_pack.py v3 —— 生成替换用的五笔系统词库包（v1.4，结构语义全按原包实测）

用户需求：
  一码：全部候选（3条，原样）
  二码：全部候选（原样）
  三码：首选
  四码：只收单字（v1.4 修正：码表行1若是词不要，只收该码下全部单字按行序）
  z 必须生效（6,627 条 z 编码）

v1.4 相对 v1.3 的 4 处改动（见 build 内注释 [FIX 1..4]）：
  FIX1 四码筛选：只收单字
  FIX2 hi 字段复用原包（原包 hi 全唯一，v1.3 填常数 0x11223344 是高嫌疑项）
  FIX3 去掉"尾部字母偏移表"——实测证明它不存在：
       原包槽位表从 0x25 起 9B/条恰好铺满到内层块（(0x15EC08-0x25)/9 = 159627 整除），
       最后一条是终止哨兵 [letter=0][v1=N][count=0]。
       前任 AI 看到的"20 项尾表/缺 a,b,c,e,s,x"是槽位表最深层叶子节点的误读
       （叶子 v1 恒等于越界值 N；字母序列有重复 w/y，不可能是每字母一条）。
  FIX4 z 变体：a = z 全保留；b = z 一码候选置空但子树保留（二分定位 z 崩溃源）

用法：
  python build_wubi_pack.py a    -> new_wubi86_v14a.bin
  python build_wubi_pack.py b    -> new_wubi86_v14b.bin

原包格式（实测）：
  主头 0x25B：+0x0C=内层块偏移 +0x10=有效节点引用总数 +0x18=(内层块偏移-0x1C，语义未定)
  槽位表（层序布局，9B/条 [u32 val=(v1<<8)|letter][pad][u32 count]）：
    v1 = 子树首条目号+1（保证同层 v1 单调递增；叶子=后继的 v1）
    count = 候选组在节点流的字节偏移（无候选=0）
  内层块 0x18B：[magic][ver][0x18][+0xC=编码表块相对偏移][0x18][+0x14=节点流长度]
  节点流：[u16 len][8B节点×len/8]，len=0 空组；节点 lo=[bit31][bits24-30 排序键][bits0-23 词条偏移]
  编码表块：原样拷贝（字符ID→默认编码，与查询无关）
"""
import struct, sys, json
from collections import OrderedDict

sys.path.insert(0, r"E:\CCSpace\projects\2026\09\豆包五笔词表逆向\scripts")
from decode_sysdict import key_at

VARIANT = (sys.argv[1].lower() if len(sys.argv) > 1 else 'a')
assert VARIANT in ('a', 'b'), '变体只能是 a 或 b'

WUBI_PATH = r"C:\Program Files\DoubaoIME\versions\v0.9.0.0\files\data\dict\642794bb90df"
PYIN_PATH = r"C:\Program Files\DoubaoIME\versions\v0.9.0.0\files\data\dict\991bca749d55"
CODE_PATH = r"C:\Users\Administrator\Documents\[ 小鹤自改 ]\简单鹤V9.3.0.txt"
W2O_PATH = r"E:\CCSpace\projects\2026\09\豆包五笔词表逆向\scripts\pinyin_word2off.json"
OUT_PATH = r"E:\CCSpace\projects\2026\09\豆包五笔词表逆向\scripts\new_wubi86_v14%s.bin" % VARIANT

MAGIC, VER = 0x7919, 0x134B107
NODE_CAP = 0x80000

wb = open(WUBI_PATH, "rb").read()
py = open(PYIN_PATH, "rb").read()
w2o = json.load(open(W2O_PATH, encoding="utf-8"))

# ---------- 1) 原包全量遍历：词 → 原包 idx24（优先同源引用） ----------
NODE_STREAM = 0x15EC20
WBASE = 0x8CFA58

def word_of(idx24):
    off = WBASE + idx24
    len2 = struct.unpack_from("<H", py, off + 6)[0]
    if len2 & 1 or len2 < 2 or len2 > 0x80:
        return None
    n = len2 >> 1
    ids = struct.unpack_from(f"<{n}H", py, off + 8)
    if any(not (0x20 <= key_at(i) < 0x30000) for i in ids):
        return None
    return "".join(chr(key_at(i)) for i in ids)

def slot_o(idx):
    o = 0x1C + idx * 9
    val = struct.unpack_from("<I", wb, o)[0]
    return val & 0xFF, val >> 8, struct.unpack_from("<I", wb, o + 5)[0]

sys.setrecursionlimit(200000)
orig_word_off = {}
orig_hi = {}          # [FIX2] idx24 -> 原包 hi 字段（词条属性）

def scan_group(cnt):
    """返回 [(idx24, hi), ...]（hi 用于 FIX2 复用）"""
    out = []
    off = NODE_STREAM + cnt
    ln = struct.unpack_from("<H", wb, off)[0]
    if ln == 0 or ln % 8 != 0 or ln > 8192:
        return out
    for k in range(ln >> 3):
        lo, hi = struct.unpack_from("<II", wb, off + 2 + k * 8)
        if lo == 0xFFFFFFFF or hi == 0:
            continue
        out.append((lo & 0xFFFFFF, hi))
    return out

def walk_orig(idx, code, level):
    # 根层(level=0，单字母)也要扫：v2 的 level>=1 会漏掉一码候选词的 hi 与 idx24
    for idx24, hi in scan_group(slot_o(idx)[2]):
        if idx24 not in orig_hi:               # [FIX2] 建 hi 映射
            orig_hi[idx24] = hi
        if code not in orig_word_off:
            w = word_of(idx24)
            if w:
                orig_word_off[w] = idx24
    if level >= 4:
        return
    for i in range(slot_o(idx)[1], slot_o(idx + 1)[1]):
        L = slot_o(i)[0]
        if 97 <= L <= 122:
            walk_orig(i, code + chr(L), level + 1)

for i in range(1, 26):
    walk_orig(i, chr(slot_o(i)[0]), 0)
print(f"[1] 原包词→偏移: {len(orig_word_off)} 词; hi 映射: {len(orig_hi)} 条")

# ---------- 2) 简单鹤筛选 ----------
PH = set("\u2460\u2461\u2462\u2463\u2464\u2465\u2466\u2467\u2468")
def is_ph(w):
    return bool(w) and all(c in PH for c in w)

by_code = OrderedDict()
for line in open(CODE_PATH, encoding="utf-8"):
    p = line.rstrip("\r\n").split("\t")
    if len(p) == 2 and p[1]:
        by_code.setdefault(p[1], []).append(p[0])

target = {}   # code -> [(word, idx24)]
skipped = []
for code, words in by_code.items():
    n = len(code)
    cands = []
    seen = set()
    if n <= 2:
        pool = words                                   # 一/二码：全部候选原样
    elif n == 3:
        pool = words[:1]                               # 三码：首选
    else:
        pool = [w for w in words if len(w) == 1]       # [FIX1] 四码：只收单字
    for w in pool:
        if w in seen:
            continue
        seen.add(w)
        idx24 = orig_word_off.get(w) or w2o.get(w)
        if idx24 is None:
            skipped.append((code, w))
            continue
        cands.append((w, idx24))
    if cands:
        target[code] = cands

# [FIX4] z 变体：b 版把 z 一码候选置空（子树保留，打 za/zz 仍有候选）
if VARIANT == 'b' and 'z' in target:
    del target['z']
    print("[FIX4] 变体 b：z 一码候选已置空（z 子树保留）")

n_refs = sum(len(v) for v in target.values())
n_ph = sum(1 for v in target.values() for w, _ in v if is_ph(w))
print(f"[2] 目标: {len(target)} 编码, {n_refs} 引用, 占位符词条保留 {n_ph}, 跳过缺失 {len(skipped)}")

# ---------- 3) trie 构建（层序布局） ----------
# trie: node = {children: {letter: node}, cands: [(w, idx24)] or None, slot_idx: None}
root = {}
def trie_insert(code, cands):
    cur = root
    for ch in code:
        cur = cur.setdefault(ch, {})
    cur["$"] = cands
for code, cands in sorted(target.items()):
    trie_insert(code, cands)

# 层序枚举所有真实前缀节点（字母序）
layers = []   # layers[level] = [(letter, node, parent_ref)]
def collect(node, level, prefix, letter):
    if level >= len(layers):
        layers.append([])
    layers[level].append((letter, node))
    for ch in sorted(k for k in node.keys() if k not in ("$", "_slot")):
        collect(node[ch], level + 1, prefix + ch, ch)
for ch in sorted(k for k in root.keys() if k != "$"):
    collect(root[ch], 0, ch, ch)
# 根节点本身在 layers[0]（letter 占位 0）

# 分配槽位索引（哨兵 0 + 层序）
slot_index = 1
node_slot = {}   # id(node) -> slot idx
for level, items in enumerate(layers):
    for letter, node in items:
        node_slot[id(node)] = slot_index
        node_slot_idx = slot_index
        node["_slot"] = slot_index
        slot_index += 1
N_SLOTS = slot_index
print(f"[3] trie 层数 {len(layers)}, 槽位条目 {N_SLOTS}（含哨兵）")

# v1 计算：内部节点 = 首子 slot+1；叶子 = 后继条目的 v1（保证非降，最后一个 = N_SLOTS+1）
# 层序倒序处理：叶子的 v1 先填占位，再从后往前用"下一个条目的 v1"覆盖
v1s = [0] * N_SLOTS
# 内部节点：v1 = 首子 slot_idx + 1
for level, items in enumerate(layers):
    for letter, node in items:
        kids = [node_slot[id(node[ch])] for ch in sorted(node.keys()) if ch not in ("$", "_slot")]
        if kids:
            v1s[node["_slot"]] = min(kids)
# 叶子（无子）从后向前填 = 下一条目的 v1（含哨兵坐标单调）
nxt = N_SLOTS + 1
for s in range(N_SLOTS - 1, 0, -1):
    if v1s[s] == 0:
        v1s[s] = nxt
    nxt = v1s[s]
v1s[0] = 1  # 哨兵

# count：候选组偏移（先建节点流）
node_stream = bytearray()
count_of_slot = [0] * N_SLOTS
group_order = []   # 字典序输出：按层序遍历即编码字典序（字母序插入保证）

_emit_n = 0
def emit_group(slot_idx, cands):
    global _emit_n
    _emit_n += 1
    if _emit_n <= 5:
        print(f"  emit_group #{_emit_n}: slot={slot_idx} cands={cands} off={len(node_stream)}")
    off = len(node_stream)
    payload = b""
    for rank, (w, idx24) in enumerate(cands):
        f7 = min(64 + rank, 127)
        lo = (1 << 31) | (f7 << 24) | idx24
        hi = orig_hi.get(idx24, 0x11223344)   # [FIX2] 复用原包 hi（词条属性）
        payload += struct.pack("<II", lo, hi)
    node_stream.extend(struct.pack("<H", len(payload)))
    node_stream.extend(payload)
    count_of_slot[slot_idx] = off

def emit_trie(node, code, level):
    if "$" in node:
        emit_group(node["_slot"], node["$"])
    if level >= 4:
        return
    for ch in sorted(k for k in node.keys() if k not in ("$", "_slot")):
        emit_trie(node[ch], code + ch, level + 1)

emit_trie(root, "", 0)
# 根层候选？root 无 "$"（一码候选挂在单字母节点）
print(f"    节点流 {len(node_stream):,}B")

# ---------- 4) 序列化 ----------
HEADER_LEN = 0x25
slot_bytes = bytearray()
for s in range(1, N_SLOTS):
    letter = layers[min(len(layers) - 1, 0)]  # placeholder, real letter below
# 需要 letter：重新层序拿 letter
slot_letter = [0] * N_SLOTS
for level, items in enumerate(layers):
    for letter, node in items:
        slot_letter[node["_slot"]] = ord(letter) if letter else 0

for s in range(1, N_SLOTS):
    slot_bytes += struct.pack("<IBI", (v1s[s] << 8) | slot_letter[s], 0, count_of_slot[s])
# 终止哨兵（模仿原包末条：[letter=0][v1=越界值N][count=0]）
slot_bytes += struct.pack("<IBI", (N_SLOTS + 1) << 8, 0, 0)

# [FIX3] 不再生成"尾部字母偏移表"
# 实测：原包槽位表从 0x25 起 9B/条恰好铺满到内层块（(0x15EC08-0x25)/9 = 159627 整除），
# 末条为终止哨兵 [letter=0][v1=N][count=0]，槽位表后没有任何表区段。
# v1.3 凭空插入的 26 条(234B)会让内层块前多出一段引擎不认识的条目。
tail = b""

inner_off = HEADER_LEN + len(slot_bytes) + len(tail)
node_len = len(node_stream)
inner = bytearray(struct.pack("<IIIIII", MAGIC, VER, 0x18, 0, 0x18, 0))  # 24B=6字段（原包实测：第7字段实为节点流前4字节）
# +0xC = 编码表块相对内层块；+0x14 = 节点流长度
enc_abs = inner_off + 0x18 + node_len
struct.pack_into("<I", inner, 0x0C, enc_abs - inner_off)
struct.pack_into("<I", inner, 0x14, node_len)

enc_block = wb[0x385CE8:]   # 编码表块原样（含尾部所有内容）

header = bytearray(HEADER_LEN)
struct.pack_into("<I", header, 0x00, MAGIC)
struct.pack_into("<I", header, 0x04, VER)
struct.pack_into("<I", header, 0x08, 0x1C)
struct.pack_into("<I", header, 0x0C, inner_off)
struct.pack_into("<I", header, 0x10, n_refs)
struct.pack_into("<I", header, 0x14, 0x1C)
# +0x18：原包实测 = inner_off - 0x1C（并非 inner_off 本身；语义未定，精确模仿）
struct.pack_into("<I", header, 0x18, inner_off - 0x1C)
struct.pack_into("<I", header, 0x1C, 0x100)
struct.pack_into("<I", header, 0x20, 0)
# 0x24 = pad 0

print(f"  [assemble] header={len(header)} slots={len(slot_bytes)} tail={len(tail)} inner={len(inner)} nodes={len(node_stream)} enc={len(enc_block)}")
out = bytes(header) + slot_bytes + tail + bytes(inner) + bytes(node_stream) + enc_block
print(f"  [assemble] inner_off 声明={inner_off:#x} 实际={HEADER_LEN+len(slot_bytes)+len(tail):#x}")
pat3 = struct.pack("<III", MAGIC, VER, 0x18)
pp = out.find(pat3)
print(f"  [assemble] 内层块实际 @ {pp:#x}")
open(OUT_PATH, "wb").write(out)
print(f"[4] 新包: {OUT_PATH} {len(out):,}B (原 {len(wb):,}B)")

# ---------- 5) 自检：新包查询 ----------
def slot_n(idx):
    o = 0x1C + idx * 9
    val = struct.unpack_from("<I", out, o)[0]
    return val & 0xFF, val >> 8, struct.unpack_from("<I", out, o + 5)[0]

def query_new(code):
    idx = 1
    for level, ch in enumerate(code):
        if level == 0:
            lo, hi = 1, 1 + len(layers[0])
        else:
            lo = slot_n(idx)[1]
            hi = slot_n(idx + 1)[1]
        idx = next((i for i in range(lo, hi) if slot_n(i)[0] == ord(ch)), None)
        if idx is None:
            return []
    cnt = slot_n(idx)[2]
    off = 0x18 + inner_off + cnt
    ln = struct.unpack_from("<H", out, off)[0]
    if ln == 0 or ln % 8 != 0:
        return []
    res = []
    for k in range(ln >> 3):
        lo, hi = struct.unpack_from("<II", out, off + 2 + k * 8)
        if lo == 0xFFFFFFFF or hi == 0:
            continue
        idx24 = lo & 0xFFFFFF
        l2 = struct.unpack_from("<H", py, WBASE + idx24 + 6)[0]
        if l2 & 1 or l2 < 2 or l2 > 0x80:
            continue
        ids = struct.unpack_from(f"<{l2>>1}H", py, WBASE + idx24 + 8)
        res.append("".join(chr(key_at(i)) for i in ids))
    return res

ok = bad = 0
fails = []
for code, cands in sorted(target.items()):
    got = query_new(code)
    want = [w for w, _ in cands]
    if got == want:
        ok += 1
    else:
        bad += 1
        if len(fails) < 10:
            fails.append((code, want, got))
print(f"[5] 新包自检: {ok} OK / {bad} FAIL")
for f in fails:
    print(f"    FAIL {f[0]}: 期望 {f[1]} 得 {f[2]}")
