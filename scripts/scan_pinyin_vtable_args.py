# -*- coding: utf-8 -*-
"""Disassemble the pinyin::Engine vtable methods and show stack-argument reads."""

import struct

import capstone
import pefile


PATH = r"C:\Program Files\DoubaoIME\versions\v1.0.0.23\ImeService.exe"
IMAGE_BASE = 0x140000000
VTABLE_RVA = 0x18B0DC8
WATCH = {3, 6, 7, 11, 16, 17, 18, 20, 23, 27, 28}


def va_to_off(pe, va):
    rva = va - IMAGE_BASE
    for s in pe.sections:
        size = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + size:
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None


def main():
    pe = pefile.PE(PATH, fast_load=True)
    data = open(PATH, "rb").read()
    vtable_off = va_to_off(pe, IMAGE_BASE + VTABLE_RVA)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for index in sorted(WATCH):
        va = struct.unpack_from("<Q", data, vtable_off + index * 8)[0]
        off = va_to_off(pe, va)
        if off is None:
            continue
        print(f"\n=== index {index} VA {va:#x} ===")
        count = 0
        for insn in md.disasm(data[off:off + 0x120], va):
            text = f"{insn.address:#x}: {insn.mnemonic} {insn.op_str}"
            print(text)
            count += 1
            if count >= 48:
                break


if __name__ == "__main__":
    main()
