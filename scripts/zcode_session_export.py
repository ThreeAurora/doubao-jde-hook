# -*- coding: utf-8 -*-
"""把 ZCode 的某一个会话导出成可读的 markdown。

ZCode 把会话存在 ~/.zcode/cli/db/db.sqlite：session / message / part 三张表，
part.data 是 JSON，type ∈ text / reasoning / tool / step-start ...

用法：
    python zcode_session_export.py --list
    python zcode_session_export.py <sessionId前缀或标题片段> [-o out.md]
"""
import argparse
import json
import os
import sqlite3
import sys

DB = os.path.expanduser(r"~\.zcode\cli\db\db.sqlite")


def connect():
    return sqlite3.connect("file:%s?mode=ro" % DB.replace("\\", "/"), uri=True)


def list_sessions(cur):
    rows = cur.execute(
        "select id, title, directory, time_created, time_updated from session "
        "order by time_created").fetchall()
    for sid, title, directory, tc, tu in rows:
        print("%s | %-50s | %s" % (sid, (title or "").replace("\n", " ")[:48], directory))


def find_session(cur, key):
    rows = cur.execute("select id, title from session").fetchall()
    exact = [r for r in rows if r[0] == key]
    if exact:
        return exact[0]
    hits = [r for r in rows if r[0].startswith(key)]
    if hits:
        return hits[0]
    hits = [r for r in rows if key in (r[1] or "")]
    if len(hits) == 1:
        return hits[0]
    if not hits:
        raise SystemExit("没找到会话: %s" % key)
    for r in hits:
        print("候选: %s | %s" % r)
    raise SystemExit("命中多个，请用更精确的 id")


def part_to_text(p):
    t = p.get("type")
    if t == "text":
        return p.get("text") or ""
    if t == "reasoning":
        return "[思考] " + (p.get("text") or "")
    if t == "step-start":
        return None
    if t == "tool":
        name = p.get("tool") or p.get("name") or "?"
        state = p.get("state") or {}
        inp = state.get("input") or p.get("input")
        out = state.get("output") or p.get("output")
        try:
            inp_s = json.dumps(inp, ensure_ascii=False)[:1200]
        except Exception:
            inp_s = str(inp)[:1200]
        try:
            out_s = json.dumps(out, ensure_ascii=False)[:2000]
        except Exception:
            out_s = str(out)[:2000]
        return "**工具 `%s`**\n\n```\nIN : %s\nOUT: %s\n```" % (name, inp_s, out_s)
    if t in ("file",):
        return "`文件变更: %s`" % json.dumps(p, ensure_ascii=False)[:400]
    return "`%s` %s" % (t, json.dumps(p, ensure_ascii=False)[:300])


def export(sid, title, out_path, include_reasoning=True, include_tools=True):
    con = connect()
    cur = con.cursor()
    msgs = cur.execute(
        "select id, data from message where session_id=? order by sequence", (sid,)
    ).fetchall()
    parts = {}
    for pid, mid, data in cur.execute(
            "select id, message_id, data from part where session_id=? order by sequence", (sid,)):
        parts.setdefault(mid, []).append(data)

    out = ["# ZCode 会话导出：%s" % (title or sid), "", "session: `%s`" % sid, ""]
    for mid, md in msgs:
        m = json.loads(md)
        role = m.get("role")
        if role not in ("user", "assistant"):
            continue
        out.append("---")
        out.append("")
        out.append("## %s" % ("主 人" if role == "user" else "AI"))
        out.append("")
        for pd in parts.get(mid, []):
            p = json.loads(pd)
            if p.get("type") == "reasoning" and not include_reasoning:
                continue
            if p.get("type") == "tool" and not include_tools:
                continue
            txt = part_to_text(p)
            if txt:
                out.append(txt)
                out.append("")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(out))
    return out_path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("key", nargs="?")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("-o", "--out", default=None)
    ap.add_argument("--no-reasoning", action="store_true")
    args = ap.parse_args()

    con = connect()
    cur = con.cursor()
    if args.list or not args.key:
        list_sessions(cur)
        return
    sid, title = find_session(cur, args.key)
    out_path = args.out or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "_zcode_%s.md" % sid[:20])
    export(sid, title, out_path, include_reasoning=not args.no_reasoning)
    print("已导出:", out_path)
    print("大小: %.1f KB" % (os.path.getsize(out_path) / 1024.0))


if __name__ == "__main__":
    sys.exit(main())
