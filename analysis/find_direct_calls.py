import argparse
import pathlib

import capstone
import pefile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=pathlib.Path)
    parser.add_argument("target_rva", type=lambda value: int(value, 0))
    parser.add_argument("--context", type=int, default=80)
    args = parser.parse_args()
    pe = pefile.PE(str(args.binary), fast_load=True)
    text = next(section for section in pe.sections if section.Name.rstrip(b"\0") == b".text")
    data = text.get_data()
    text_rva = text.VirtualAddress
    image_base = pe.OPTIONAL_HEADER.ImageBase
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for offset, byte in enumerate(data[:-4]):
        if byte != 0xE8:
            continue
        displacement = int.from_bytes(data[offset + 1:offset + 5], "little", signed=True)
        call_rva = text_rva + offset
        if call_rva + 5 + displacement != args.target_rva:
            continue
        print(f"\ncall_rva=0x{call_rva:X}")
        start = max(0, offset - args.context)
        chunk = data[start:offset + 5]
        for instruction in md.disasm(chunk, image_base + text_rva + start):
            print(f"  0x{instruction.address - image_base:X}: {instruction.mnemonic} {instruction.op_str}")


if __name__ == "__main__":
    main()
