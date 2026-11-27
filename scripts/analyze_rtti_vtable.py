# -*- coding: utf-8 -*-
"""从 MSVC RTTI 找 Pinyin26ConvertState 的虚表和方法。

只读 ImeService.exe，不修改任何文件。
"""

import struct
import sys

import pefile


PATH = r"C:\Program Files\DoubaoIME\versions\v1.0.0.23\ImeService.exe"
CLASS_NAME = b".?AVPinyin26ConvertState@shell@@"
IMAGE_BASE = 0x140000000


def rva_to_off(pe, rva):
    for s in pe.sections:
        size = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + size:
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None


def off_to_rva(pe, off):
    for s in pe.sections:
        if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
            return s.VirtualAddress + (off - s.PointerToRawData)
    return None


def main():
    pe = pefile.PE(PATH, fast_load=True)
    data = open(PATH, "rb").read()

    name_off = data.find(CLASS_NAME)
    if name_off < 0:
        sys.exit("class name not found")
    td_off = name_off - 16
    td_rva = off_to_rva(pe, td_off)
    print("class name file offset", hex(name_off))
    print("TypeDescriptor file offset", hex(td_off), "RVA", hex(td_rva))
    print("TD head", data[td_off:td_off + 32].hex(" "))

    td_rva_bytes = struct.pack("<I", td_rva)
    cols = []
    start = 0
    while True:
        p = data.find(td_rva_bytes, start)
        if p < 0:
            break
        start = p + 1
        # COL starts 0x0C bytes before pTypeDescriptor
        col_off = p - 0x0C
        if col_off < 0:
            continue
        sig, offset, cd = struct.unpack_from("<III", data, col_off)
        if sig == 1:
            col_rva = off_to_rva(pe, col_off)
            cols.append((col_off, col_rva, offset, cd))
    print("COL candidates", [(hex(o), hex(r), off, cd) for o, r, off, cd in cols])

    for col_off, col_rva, offset, cd in cols:
        col_va = IMAGE_BASE + col_rva
        ptr = struct.pack("<Q", col_va)
        positions = []
        start = 0
        while True:
            p = data.find(ptr, start)
            if p < 0:
                break
            positions.append(p)
            start = p + 1
        print("COL VA", hex(col_va), "pointer positions", [hex(x) for x in positions[:20]])
        for p in positions[:4]:
            vt_off = p + 8
            vt_rva = off_to_rva(pe, vt_off)
            print("  vtable candidate", hex(vt_rva), "file", hex(vt_off))
            out = []
            for i in range(24):
                q = struct.unpack_from("<Q", data, vt_off + i * 8)[0]
                if q == 0:
                    break
                rva = q - IMAGE_BASE
                if not (0 < rva < 0x2000000):
                    break
                out.append((i, hex(q), hex(rva)))
            print("  methods", out)


if __name__ == "__main__":
    main()
