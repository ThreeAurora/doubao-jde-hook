import argparse
import pathlib

import capstone
import pefile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=pathlib.Path)
    parser.add_argument("rva", type=lambda value: int(value, 0))
    parser.add_argument("--max-bytes", type=int, default=0x400)
    args = parser.parse_args()
    pe = pefile.PE(str(args.binary), fast_load=True)
    pe.parse_data_directories(
        directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"]]
    )
    function = next(
        (
            entry.struct
            for entry in pe.DIRECTORY_ENTRY_EXCEPTION
            if entry.struct.BeginAddress <= args.rva < entry.struct.EndAddress
        ),
        None,
    )
    if function is None:
        raise SystemExit("RVA is not inside a registered function")
    length = min(args.max_bytes, function.EndAddress - function.BeginAddress)
    data = pe.get_data(function.BeginAddress, length)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    print(
        f"function=0x{function.BeginAddress:X}-0x{function.EndAddress:X} "
        f"requested=0x{args.rva:X}"
    )
    for instruction in md.disasm(data, pe.OPTIONAL_HEADER.ImageBase + function.BeginAddress):
        marker = ">" if instruction.address - pe.OPTIONAL_HEADER.ImageBase == args.rva else " "
        print(
            f"{marker} 0x{instruction.address - pe.OPTIONAL_HEADER.ImageBase:X}: "
            f"{instruction.mnemonic} {instruction.op_str}"
        )


if __name__ == "__main__":
    main()
