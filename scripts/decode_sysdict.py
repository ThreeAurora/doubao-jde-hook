# -*- coding: utf-8 -*-
"""
decode_sysdict.py —— 豆包五笔系统词库完整解码器（2026-09-14 破译闭环）

结构（全部实测验证：aaaa→工 / hhhh→目 / bbbb→子）：
  五笔包 642794bb90df (magic 0x7919, ver 20230407):
    +0x1C   槽位表（分层 trie，9B/条）：[u32 val=(v1<<8|letter)][pad][u32 count]
            letter=第 N 码字符；v1-1=子树起始条目号；count=节点流字节偏移
    +0x15EC20 节点流：[u16 len][8B 节点×len/8]
            节点 lo=[bit31][bits24-30 排序键][bits0-23 词条偏移 idx24]
            节点 lo==-1 或 hi==0 → 跳过
    +0x385D04 编码表：32350 项 × 4B 定长五笔编码（短码 null 填充）
  拼音包 991bca749d55 (magic 0x2AFA, 22.5MB，与五笔共享词条):
    +0x8CFA58 词条数组（idx24 字节偏移寻址）:
            [6B meta][u16 len2][u16 字符ID × len2/2]
            len2 奇数=无效；len2/2 ≤ 0x40
    +0x1552E96 键数组：u32[字符ID] 低16位 = UTF-16 码点
"""
import struct, sys, json

WUBI = r"C:\Program Files\DoubaoIME\versions\v0.9.0.0\files\data\dict\642794bb90df"
PYIN = r"C:\Program Files\DoubaoIME\versions\v0.9.0.0\files\data\dict\991bca749d55"

SLOT_BASE = 0x1C          # 槽位表（条0=哨兵，条1..=根层a-y）
NODE_STREAM = 0x15EC20    # 节点流
ENC_TABLE = 0x385D04      # 编码表（4B 定长）
N_ENC = 32350             # 编码表条目数（块头 +0x10）

WORD_BASE = 0x8CFA58      # 拼音包词条数组
KEY_BASE = 0x1552E96      # 拼音包键数组

wb = open(WUBI, "rb").read()
py = open(PYIN, "rb").read()

def slot(idx):
    o = SLOT_BASE + idx * 9
    val = struct.unpack_from("<I", wb, o)[0]
    cnt = struct.unpack_from("<I", wb, o + 5)[0]
    return val & 0xFF, val >> 8, cnt

def query(code):
    """五笔编码 → (词条偏移 idx24, 排序键) 列表"""
    idx = 1  # 条0=哨兵
    for level, ch in enumerate(code):
        if level == 0:
            lo, hi = 1, 26
        else:
            lo = slot(idx)[1] - 1 + 1   # 子树起点（含哨兵坐标 +1）
            hi = slot(idx + 1)[1] - 1 + 1
        found = None
        for i in range(lo, hi):
            if slot(i)[0] == ord(ch):
                found = i
                break
        if found is None:
            return []
        idx = found
    cnt = slot(idx)[2]
    off = NODE_STREAM + cnt
    ln = struct.unpack_from("<H", wb, off)[0]
    if ln == 0 or ln % 8 != 0:
        return []
    out = []
    for k in range(ln >> 3):
        lo, hi = struct.unpack_from("<II", wb, off + 2 + k * 8)
        if lo == 0xFFFFFFFF or hi == 0:
            continue
        out.append((lo & 0xFFFFFF, (lo >> 24) & 0x7F))
    return out

def key_at(cid):
    return struct.unpack_from("<I", py, KEY_BASE + cid * 4)[0] & 0xFFFF

def word_of(idx24):
    """词条偏移 → 词文本（UTF-16）"""
    off = WORD_BASE + idx24
    len2 = struct.unpack_from("<H", py, off + 6)[0]
    if len2 & 1 or len2 < 2 or len2 > 0x80:
        return None
    n = len2 >> 1
    if n > 0x40:
        return None
    ids = struct.unpack_from(f"<{n}H", py, off + 8)
    try:
        return "".join(chr(key_at(i)) for i in ids)
    except Exception:
        return None

def enc_of(entry):
    """编码表条目号 → 编码串"""
    o = ENC_TABLE + entry * 4
    raw = wb[o:o + 4]
    return raw.rstrip(b"\x00").decode("ascii", errors="replace")

def search(code):
    """编码 → 候选词列表（去重保序）"""
    seen = []
    for idx24, rank in sorted(query(code), key=lambda t: t[1]):
        w = word_of(idx24)
        if w and w not in [s[0] for s in seen]:
            seen.append((w, idx24))
    return seen

if __name__ == "__main__":
    # 自检
    checks = {"aaaa": "工", "hhhh": "目", "bbbb": "子"}
    ok = True
    for code, want in checks.items():
        r = search(code)
        got = r[0][0] if r else "?"
        stat = "OK" if got == want else "FAIL"
        if got != want:
            ok = False
        print(f"[{stat}] {code} -> {got!r}  全部候选: {[w for w, _ in r]}")
    if not ok:
        sys.exit("自检失败")

    if len(sys.argv) > 1 and sys.argv[1] == "--full":
        # 全量遍历：递归 trie 所有层，导出 编码→词
        results = {}
        def walk(idx, prefix, level):
            if level > 4:
                return
            lo = slot(idx)[1] - 1 + 1 if level else 1
            # 当前条目的子树
            v1 = slot(idx)[1]
            v1n = slot(idx + 1)[1]
            child_lo, child_hi = v1 - 1 + 1, v1n - 1 + 1
            cnt = slot(idx)[2]
            if cnt:
                for idx24, rank in query_nodes(cnt):
                    w = word_of(idx24)
                    if w:
                        results.setdefault(w, []).append((prefix, rank))
            for i in range(child_lo, min(child_hi, child_lo + 25)):
                L, v1c, cntc = slot(i)
                ch = chr(L) if 97 <= L <= 122 else None
                if ch is None:
                    continue
                walk(i, prefix + ch, level + 1)

        def query_nodes(cnt):
            off = NODE_STREAM + cnt
            ln = struct.unpack_from("<H", wb, off)[0]
            if ln == 0 or ln % 8 != 0:
                return []
            out = []
            for k in range(ln >> 3):
                lo, hi = struct.unpack_from("<II", wb, off + 2 + k * 8)
                if lo == 0xFFFFFFFF or hi == 0:
                    continue
                out.append((lo & 0xFFFFFF, (lo >> 24) & 0x7F))
            return out

        # 根层 25 条
        total = 0
        for i in range(1, 26):
            L, v1, cnt = slot(i)
            ch = chr(L)
            for idx24, rank in query_nodes(cnt):
                w = word_of(idx24)
                if w:
                    results.setdefault(w, []).append((ch, rank))
            walk(i, ch, 1)
            total += 1
            if total % 5 == 0:
                print(f"  根层进度 {total}/25, 词数 {len(results)}", file=sys.stderr)
        with open(r"E:\CCSpace\projects\2026\09\豆包五笔词表逆向\scripts\wubi_dict_dump.json", "w", encoding="utf-8") as f:
            json.dump({w: sorted(set(c for c, _ in cs)) for w, cs in results.items()},
                      f, ensure_ascii=False, indent=0)
        print(f"全量导出完成: {len(results)} 词")
