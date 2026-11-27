# -*- coding: utf-8 -*-
"""向指定窗口发送真实按键，用于观察豆包 IME 的组码/候选行为。

示例：
    python ime_type_test.py --hwnd 0x123456 --text nihao --space
    python ime_type_test.py --title 记事本 --text nihao --space
"""

import argparse
import ctypes
import ctypes.wintypes as w
import sys
import time

sys.path.insert(0, r"E:\CCSpace\projects\2026\09\豆包五笔词表逆向\scripts")
import probe_ime_state

user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
user32.SetForegroundWindow.argtypes = [w.HWND]
user32.SetForegroundWindow.restype = w.BOOL
user32.ShowWindow.argtypes = [w.HWND, ctypes.c_int]
user32.ShowWindow.restype = w.BOOL
user32.GetForegroundWindow.restype = w.HWND
user32.GetWindowThreadProcessId.argtypes = [w.HWND, ctypes.POINTER(w.DWORD)]
user32.GetWindowThreadProcessId.restype = w.DWORD
kernel32.GetCurrentThreadId.restype = w.DWORD
user32.AttachThreadInput.argtypes = [w.DWORD, w.DWORD, w.BOOL]
user32.AttachThreadInput.restype = w.BOOL
user32.BringWindowToTop.argtypes = [w.HWND]
user32.BringWindowToTop.restype = w.BOOL
user32.SwitchToThisWindow.argtypes = [w.HWND, w.BOOL]
user32.keybd_event.argtypes = [w.BYTE, w.BYTE, w.DWORD, ctypes.POINTER(ctypes.c_ulong)]
user32.MapVirtualKeyW.argtypes = [w.UINT, w.UINT]
user32.MapVirtualKeyW.restype = w.UINT
user32.EnumWindows.argtypes = [ctypes.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM), w.LPARAM]
user32.GetWindowTextW.argtypes = [w.HWND, w.LPWSTR, ctypes.c_int]
user32.GetWindowTextLengthW.argtypes = [w.HWND]
user32.IsWindowVisible.argtypes = [w.HWND]
user32.IsWindowVisible.restype = w.BOOL
user32.GetWindowRect.argtypes = [w.HWND, ctypes.POINTER(w.RECT)]
user32.GetWindowRect.restype = w.BOOL
user32.SetCursorPos.argtypes = [ctypes.c_int, ctypes.c_int]
user32.SetCursorPos.restype = w.BOOL
user32.mouse_event.argtypes = [w.DWORD, w.DWORD, w.DWORD, w.DWORD, ctypes.c_size_t]

VK = {chr(c).lower(): c for c in range(ord("A"), ord("Z") + 1)}
VK.update({str(d): ord(str(d)) for d in range(10)})
VK[" "] = 0x20
VK["\n"] = 0x0D
VK["'"] = 0xDE


def window_title(hwnd):
    n = user32.GetWindowTextLengthW(hwnd)
    buf = ctypes.create_unicode_buffer(n + 2)
    user32.GetWindowTextW(hwnd, buf, n + 2)
    return buf.value


def find_window(title_part):
    found = []
    CB = ctypes.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)

    def cb(hwnd, _):
        if not user32.IsWindowVisible(hwnd):
            return True
        t = window_title(hwnd)
        if title_part.lower() in t.lower():
            found.append((hwnd, t))
        return True

    user32.EnumWindows(CB(cb), 0)
    return found[0] if found else (None, None)


def force_foreground(hwnd):
    current_thread = kernel32.GetCurrentThreadId()
    foreground = user32.GetForegroundWindow()
    foreground_process = w.DWORD()
    target_process = w.DWORD()
    foreground_thread = user32.GetWindowThreadProcessId(foreground, ctypes.byref(foreground_process))
    target_thread = user32.GetWindowThreadProcessId(hwnd, ctypes.byref(target_process))
    attached = []
    for thread in (foreground_thread, target_thread):
        if thread and thread != current_thread and thread not in attached:
            if user32.AttachThreadInput(current_thread, thread, True):
                attached.append(thread)
    try:
        user32.ShowWindow(hwnd, 9)
        user32.SetForegroundWindow(hwnd)
        user32.BringWindowToTop(hwnd)
        user32.SwitchToThisWindow(hwnd, True)
        time.sleep(0.35)
    finally:
        for thread in reversed(attached):
            user32.AttachThreadInput(current_thread, thread, False)
    return user32.GetForegroundWindow() == hwnd


def press(vk, hold=0.03):
    scan = user32.MapVirtualKeyW(vk, 0)
    user32.keybd_event(vk, scan, 0, None)
    time.sleep(hold)
    user32.keybd_event(vk, scan, 2, None)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hwnd", default=None)
    ap.add_argument("--title", default=None)
    ap.add_argument("--text", default="nihao")
    ap.add_argument("--space", action="store_true")
    ap.add_argument("--enter", action="store_true")
    ap.add_argument("--digit", type=int, default=None)
    ap.add_argument("--clear", action="store_true")
    ap.add_argument("--click", action="store_true")
    ap.add_argument("--click-bottom", action="store_true")
    ap.add_argument("--abs-x", type=int, default=None)
    ap.add_argument("--abs-y", type=int, default=None)
    ap.add_argument("--gap", type=float, default=0.09)
    ap.add_argument("--wait", type=float, default=0.6)
    args = ap.parse_args()

    if args.hwnd:
        hwnd = int(args.hwnd, 0)
        title = window_title(hwnd)
    else:
        hwnd, title = find_window(args.title or "记事本")
        if hwnd is None:
            hwnd, title = find_window(args.title or "Notepad")
    if hwnd is None:
        sys.exit("找不到目标窗口")

    print("target hwnd=0x%X title=%r" % (hwnd, title))
    if not force_foreground(hwnd):
        sys.exit("target window did not become foreground")
    time.sleep(args.wait)
    if args.abs_x is not None and args.abs_y is not None:
        user32.SetCursorPos(args.abs_x, args.abs_y)
        time.sleep(0.1)
        user32.mouse_event(0x0002, 0, 0, 0, 0)
        user32.mouse_event(0x0004, 0, 0, 0, 0)
        time.sleep(args.wait)
    elif args.click or args.click_bottom:
        rect = w.RECT()
        if user32.GetWindowRect(hwnd, ctypes.byref(rect)):
            x = (rect.left + rect.right) // 2
            y = rect.bottom - 80 if args.click_bottom else rect.top + 60
            user32.SetCursorPos(x, y)
            time.sleep(0.1)
            user32.mouse_event(0x0002, 0, 0, 0, 0)  # left down
            user32.mouse_event(0x0004, 0, 0, 0, 0)  # left up
            time.sleep(args.wait)
    print("before:", probe_ime_state.sample())

    if args.clear:
        ctrl = user32.MapVirtualKeyW(0x11, 0)
        user32.keybd_event(0x11, ctrl, 0, None)
        press(ord("A"))
        user32.keybd_event(0x11, ctrl, 2, None)
        press(0x2E)  # Delete
        time.sleep(args.gap)

    for ch in args.text:
        vk = VK.get(ch.lower())
        if vk is None:
            print("skip unsupported char %r" % ch)
            continue
        press(vk)
        time.sleep(args.gap)
    if args.digit is not None:
        press(ord(str(args.digit)))
        time.sleep(args.gap)
    if args.space:
        press(VK[" "])
        time.sleep(args.gap)
    if args.enter:
        press(VK["\n"])

    time.sleep(args.wait)
    print("after:", probe_ime_state.sample())
    print("done")


if __name__ == "__main__":
    main()
