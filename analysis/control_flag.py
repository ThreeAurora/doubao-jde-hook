# -*- coding: utf-8 -*-
"""Read or write a flag in the loader's shared control block."""

import argparse
import ctypes
import ctypes.wintypes as wt


kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.OpenFileMappingW.argtypes = [wt.DWORD, wt.BOOL, wt.LPCWSTR]
kernel32.OpenFileMappingW.restype = wt.HANDLE
kernel32.MapViewOfFile.argtypes = [wt.HANDLE, wt.DWORD, wt.DWORD, wt.DWORD, ctypes.c_size_t]
kernel32.MapViewOfFile.restype = ctypes.c_void_p
kernel32.UnmapViewOfFile.argtypes = [ctypes.c_void_p]

FILE_MAP_WRITE = 0x0002
OFFSETS = {
    "enabled": 0,
    "single_char": 4,
    "raw_len": 8,
    "raw_seq": 12,
    "insert_enabled": 80,
    "commit_len": 84,
    "translate_enabled": 152,
    "track_raw": 156,
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("name", choices=sorted(OFFSETS))
    parser.add_argument("value", nargs="?", type=int)
    args = parser.parse_args()

    mapping = kernel32.OpenFileMappingW(FILE_MAP_WRITE, False, "Local\\DoubaoTableHook.Control")
    if not mapping:
        raise SystemExit("control mapping not found")
    view = kernel32.MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, 160)
    if not view:
        raise SystemExit("map view failed")
    try:
        address = view + OFFSETS[args.name]
        current = ctypes.c_int.from_address(address).value
        if args.value is None:
            print("%s=%d" % (args.name, current))
        else:
            ctypes.c_int.from_address(address).value = args.value
            print("%s %d -> %d" % (args.name, current, args.value))
    finally:
        kernel32.UnmapViewOfFile(view)


if __name__ == "__main__":
    main()
