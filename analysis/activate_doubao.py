import ctypes
import ctypes.wintypes as wt
import sys
import uuid


def guid(value):
    return (ctypes.c_byte * 16).from_buffer_copy(uuid.UUID(value).bytes_le)


CLSID_INPUT_PROCESSOR_PROFILES = guid("{33C53A50-F456-4884-B049-85FD643ECFED}")
IID_ITF_INPUT_PROCESSOR_PROFILES = guid("{1F02B6C5-7842-4EE6-8A0B-9A24183A95CA}")
DOUBAO_CLSID = guid("{9D2B2E2B-3C93-4D2F-9D35-6EEB85F0D2B0}")
DOUBAO_PROFILE = guid("{2B4D4B3A-4D4F-4C0A-8E66-7F771A2B9C10}")

ole32 = ctypes.WinDLL("ole32", use_last_error=True)
ole32.CoInitializeEx.argtypes = [ctypes.c_void_p, wt.DWORD]
ole32.CoInitializeEx.restype = ctypes.c_long
ole32.CoCreateInstance.argtypes = [
    ctypes.POINTER(ctypes.c_byte * 16),
    ctypes.c_void_p,
    wt.DWORD,
    ctypes.POINTER(ctypes.c_byte * 16),
    ctypes.POINTER(ctypes.c_void_p),
]
ole32.CoCreateInstance.restype = ctypes.c_long
ole32.CoUninitialize.argtypes = []


def vtable_method(pointer, index, argtypes, restype=ctypes.c_long):
    table = ctypes.cast(pointer, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))).contents
    return ctypes.WINFUNCTYPE(restype, ctypes.c_void_p, *argtypes)(table[index])


def main():
    result = ole32.CoInitializeEx(None, 2)
    if result < 0:
        raise ctypes.WinError(result)
    profiles = ctypes.c_void_p()
    try:
        result = ole32.CoCreateInstance(
            CLSID_INPUT_PROCESSOR_PROFILES,
            None,
            1,
            IID_ITF_INPUT_PROCESSOR_PROFILES,
            ctypes.byref(profiles),
        )
        if result < 0:
            raise ctypes.WinError(result)
        activate = vtable_method(
            profiles,
            10,
            [ctypes.POINTER(ctypes.c_byte * 16), wt.LANGID, ctypes.POINTER(ctypes.c_byte * 16)],
        )
        result = activate(profiles, DOUBAO_CLSID, 0x0804, DOUBAO_PROFILE)
        print(f"activate_hr=0x{result & 0xFFFFFFFF:08X}")
        if result < 0:
            raise ctypes.WinError(result)
    finally:
        if profiles:
            release = vtable_method(profiles, 2, [])
            release(profiles)
        ole32.CoUninitialize()


if __name__ == "__main__":
    try:
        main()
    except OSError as exc:
        print(exc, file=sys.stderr)
        raise SystemExit(1)
