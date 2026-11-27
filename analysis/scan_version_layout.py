import argparse
import pathlib

import capstone
import pefile


PATTERNS = {
    "input_state": bytes.fromhex("48 83 ec 28 65 48 8b 04 25 58 00 00 00"),
    "assign_wide": bytes.fromhex(
        "48 89 5c 24 08 48 89 6c 24 10 48 89 74 24 18 "
        "57 41 56 41 57 48 83 ec 20 48 8b 71 18"
    ),
    "build_syllables": bytes.fromhex(
        "48 89 4c 24 08 41 56 48 83 ec 30 "
        "48 c7 44 24 20 fe ff ff ff"
    ),
    "make_phrase": bytes.fromhex(
        "40 53 55 56 57 41 54 41 56 41 57 "
        "48 83 ec 50 48 c7 44 24 30 fe ff ff ff"
    ),
    "insert_candidate": bytes.fromhex(
        "48 89 5c 24 08 4c 89 44 24 18 57 "
        "48 83 ec 20 48 8b 41 08"
    ),
    "candidate_count": bytes.fromhex("48 8b 41 10 48 2b 41 08"),
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=pathlib.Path)
    args = parser.parse_args()
    pe = pefile.PE(str(args.binary), fast_load=True)
    pe.parse_data_directories(
        directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"]]
    )
    function_starts = {
        entry.struct.BeginAddress for entry in pe.DIRECTORY_ENTRY_EXCEPTION
    }
    text = next(section for section in pe.sections if section.Name.rstrip(b"\0") == b".text")
    text_rva = text.VirtualAddress
    data = text.get_data()

    print(f"binary={args.binary}")
    print(f"image_base=0x{pe.OPTIONAL_HEADER.ImageBase:X}")
    print(f"timestamp=0x{pe.FILE_HEADER.TimeDateStamp:X}")
    print(f"image_size=0x{pe.OPTIONAL_HEADER.SizeOfImage:X}")
    print(f"function_starts={len(function_starts)}")

    for name, pattern in PATTERNS.items():
        matches = []
        offset = 0
        while True:
            found = data.find(pattern, offset)
            if found < 0:
                break
            rva = text_rva + found
            matches.append((rva, rva in function_starts))
            offset = found + 1
        print(f"{name}: " + ", ".join(
            f"0x{rva:X}{'*' if is_start else ''}"
            for rva, is_start in matches
        ))

    prefix = bytes.fromhex("48 8b ce e8")
    suffix = bytes.fromhex("44 3b f0")
    offset = 0
    print("page_blocks:")
    while True:
        found = data.find(prefix, offset)
        if found < 0:
            break
        rva = text_rva + found
        offset = found + 1
        if found + 11 > len(data) or data[found + 8:found + 11] != suffix:
            continue
        displacement = int.from_bytes(data[found + 4:found + 8], "little", signed=True)
        target = rva + 9 + displacement
        target_offset = target - text_rva
        valid = False
        if 0 <= target_offset <= len(data) - 8:
            valid = data[target_offset:target_offset + 8] == PATTERNS["candidate_count"]
        print(
            f"  rva=0x{rva:X} function_start={rva in function_starts} "
            f"target=0x{target:X} count_valid={valid}"
        )


if __name__ == "__main__":
    main()
