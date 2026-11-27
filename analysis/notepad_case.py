# -*- coding: utf-8 -*-
"""Type a code into the running Notepad and read the edit text back."""

import argparse
import ctypes
import ctypes.wintypes as wt
import pathlib
import sys
import time


ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ime_type_test
import probe_ime_state


user32 = ctypes.WinDLL("user32", use_last_error=True)
user32.SendMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
user32.SendMessageW.restype = ctypes.c_ssize_t
user32.GetClassNameW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
user32.EnumChildWindows.argtypes = [wt.HWND, ctypes.c_void_p, wt.LPARAM]
user32.GetForegroundWindow.restype = wt.HWND


def children(hwnd):
    found = []
    CB = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
    def callback(child, _):
        name = ctypes.create_unicode_buffer(128)
        user32.GetClassNameW(child, name, 128)
        found.append((child, name.value))
        return True
    user32.EnumChildWindows(hwnd, CB(callback), 0)
    return found


def edit_text(hwnd):
    length = user32.SendMessageW(hwnd, 0x000E, 0, 0)
    buffer = ctypes.create_unicode_buffer(length + 2)
    user32.SendMessageW(hwnd, 0x000D, length + 1, ctypes.addressof(buffer))
    return buffer.value


def set_text(hwnd, text):
    buffer = ctypes.create_unicode_buffer(text)
    user32.SendMessageW(hwnd, 0x000C, 0, ctypes.addressof(buffer))


def tap(vk, delay=0.15):
    scan = user32.MapVirtualKeyW(vk, 0)
    user32.keybd_event(vk, scan, 0, None)
    time.sleep(0.02)
    user32.keybd_event(vk, scan, 2, None)
    time.sleep(delay)


VK = {chr(c).lower(): c for c in range(ord("A"), ord("Z") + 1)}
VK[";"] = 0xBA
VK["'"] = 0xDE


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("code")
    parser.add_argument("--space", action="store_true")
    parser.add_argument("--settle", type=float, default=1.0)
    parser.add_argument("--trace", action="store_true")
    args = parser.parse_args()

    sys.path.insert(0, str(ROOT / "analysis"))
    import activate_doubao
    activate_doubao.main()

    hwnd, title = ime_type_test.find_window("记事本")
    if hwnd is None:
        raise SystemExit("Notepad not found")
    edit = None
    for child, name in children(hwnd):
        if name == "Edit" or "Rich" in name:
            edit = child
            break
    if edit is None:
        raise SystemExit("Notepad edit not found")
    if not ime_type_test.force_foreground(hwnd):
        raise SystemExit("Notepad foreground failed")
    time.sleep(0.4)
    if user32.GetForegroundWindow() != hwnd:
        raise SystemExit("Notepad is not foreground")
    set_text(edit, "")
    time.sleep(0.2)
    state = probe_ime_state.sample()
    if not state["native"]:
        tap(0x10, 0.4)
        state = probe_ime_state.sample()
    print("hwnd=0x%X edit=0x%X title=%r native=%s mode=%s" % (
        hwnd or 0, edit or 0, title, state["native"], state["mode"]))
    if not state["native"]:
        raise SystemExit("Doubao is not in Chinese mode")
    for character in args.code:
        tap(VK[character.lower()], 0.22)
        if args.trace:
            print("after %s:" % character, repr(edit_text(edit)))
    time.sleep(0.4)
    print("text before:", repr(edit_text(edit)))
    if args.space:
        tap(0x20, 0.1)
    time.sleep(args.settle)
    print("text after:", repr(edit_text(edit)))


if __name__ == "__main__":
    main()
