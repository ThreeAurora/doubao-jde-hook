import pathlib
import sys

import capstone
import pefile


def main():
    path = pathlib.Path(sys.argv[1])
    pe = pefile.PE(str(path), fast_load=True)
    section = next(section for section in pe.sections if section.Name.rstrip(b"\0") == b".text")
    rva = section.VirtualAddress
    data = section.get_data()
    base = pe.OPTIONAL_HEADER.ImageBase
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    calls = []
    for instruction in md.disasm(data, base + rva):
        if instruction.mnemonic != "call" or not instruction.operands:
            continue
        operand = instruction.operands[0]
        if operand.type != capstone.x86.X86_OP_MEM or operand.mem.base != capstone.x86.X86_REG_RIP:
            continue
        target = instruction.address + instruction.size + operand.mem.disp
        calls.append((instruction.address, target))

    for index in range(len(calls) - 3):
        window = calls[index:index + 4]
        targets = [target for _, target in window]
        if all(targets[offset + 1] - targets[offset] == 8 for offset in range(3)):
            print("sequence")
            for address, target in window:
                print(f"  call={address:#x} slot={target:#x}")


if __name__ == "__main__":
    main()
