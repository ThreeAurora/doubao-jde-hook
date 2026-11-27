import ctypes
import ctypes.wintypes as wt


user32 = ctypes.WinDLL("user32", use_last_error=True)
user32.EnumWindows.argtypes = [
    ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM),
    wt.LPARAM,
]
user32.GetClassNameW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
user32.PostMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
user32.FindWindowW.argtypes = [wt.LPCWSTR, wt.LPCWSTR]
user32.FindWindowW.restype = wt.HWND


def main():
    found = []

    @ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
    def callback(hwnd, _):
        name = ctypes.create_unicode_buffer(256)
        user32.GetClassNameW(hwnd, name, 256)
        if name.value == "DoubaoTableTrayWindow":
            found.append(hwnd)
        return True

    user32.EnumWindows(callback, 0)
    window = user32.FindWindowW("DoubaoTableTrayWindow", None)
    if not window and found:
        window = found[0]
    if not window:
        raise SystemExit("tray window not found")
    if not user32.PostMessageW(window, 0x0010, 0, 0):
        raise ctypes.WinError(ctypes.get_last_error())
    print(f"posted WM_CLOSE to {window}")


if __name__ == "__main__":
    main()
