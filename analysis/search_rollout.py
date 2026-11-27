import argparse
import json
import pathlib


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("rollout", type=pathlib.Path)
    parser.add_argument("keywords", nargs="+")
    parser.add_argument("--max-chars", type=int, default=6000)
    args = parser.parse_args()

    for line_number, line in enumerate(args.rollout.open(encoding="utf-8"), 1):
        record = json.loads(line)
        payload = record.get("payload", {})
        if record.get("type") != "response_item":
            continue
        if payload.get("type") == "message":
            text = "\n".join(
                item.get("text", "")
                for item in payload.get("content", [])
                if isinstance(item, dict)
            )
        elif payload.get("type") == "custom_tool_call":
            text = payload.get("input", "")
        else:
            continue
        if any(keyword in text for keyword in args.keywords):
            print(f"\n[{line_number}] {payload.get('type')} role={payload.get('role')}")
            print(text[:args.max_chars])


if __name__ == "__main__":
    main()
