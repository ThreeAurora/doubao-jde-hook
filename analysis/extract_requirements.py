import argparse
import json
import pathlib
import re


KEYWORDS = re.compile(r"①|②|③|单字|四码|调频|排序|联想|简单鹤|候选|首选|首位|词库")


def text_of(payload):
    return "\n".join(
        item.get("text", "")
        for item in payload.get("content", [])
        if isinstance(item, dict)
    ).strip()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("rollout", type=pathlib.Path)
    parser.add_argument("--role", choices=["user", "assistant", "both"], default="both")
    parser.add_argument("--context", type=int, default=0)
    parser.add_argument("--max-chars", type=int, default=5000)
    parser.add_argument("--start-line", type=int, default=0)
    parser.add_argument("--end-line", type=int, default=2**63 - 1)
    args = parser.parse_args()

    records = []
    for line_number, line in enumerate(args.rollout.open(encoding="utf-8"), 1):
        record = json.loads(line)
        payload = record.get("payload", {})
        if record.get("type") != "response_item" or payload.get("type") != "message":
            continue
        role = payload.get("role")
        if role not in ("user", "assistant"):
            continue
        text = text_of(payload)
        if text and KEYWORDS.search(text) and args.start_line <= line_number <= args.end_line:
            records.append((line_number, role, text))

    selected = set()
    for index, (_, role, _) in enumerate(records):
        if args.role != "both" and role != args.role:
            continue
        for offset in range(-args.context, args.context + 1):
            if 0 <= index + offset < len(records):
                selected.add(index + offset)

    for index in sorted(selected):
        line_number, role, text = records[index]
        print(f"\n[{line_number}] {role}\n{text[:args.max_chars]}")


if __name__ == "__main__":
    main()
