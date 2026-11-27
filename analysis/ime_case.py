# -*- coding: utf-8 -*-
"""Deterministic Doubao IME test window.

Creates its own edit window, forces it to the foreground, verifies focus and
IME mode, types a code, and reads back both the composition and committed text.
This avoids the earlier failure where keystrokes landed in an unrelated window.
"""

import argparse
import ctypes
import ctypes.wintypes as wt
import pathlib
import sys
import time


ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import probe_ime_state


user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
imm32 = ctypes.WinDLL("imm32", use_last_error=True)
gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)

LRESULT = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)

user32.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
user32.DefWindowProcW.restype = LRESULT
user32.RegisterClassW.argtypes = [ctypes.c_void_p]
user32.RegisterClassW.restype = wt.ATOM
user32.CreateWindowExW.argtypes = [
    wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD,
    ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
    wt.HWND, wt.HMENU, wt.HINSTANCE, ctypes.c_void_p,
]
user32.CreateWindowExW.restype = wt.HWND
user32.ShowWindow.argtypes = [wt.HWND, ctypes.c_int]
user32.SetForegroundWindow.argtypes = [wt.HWND]
user32.SetForegroundWindow.restype = wt.BOOL
user32.BringWindowToTop.argtypes = [wt.HWND]
user32.GetForegroundWindow.restype = wt.HWND
user32.GetFocus.restype = wt.HWND
user32.SetFocus.argtypes = [wt.HWND]
user32.SetFocus.restype = wt.HWND
user32.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
user32.GetWindowThreadProcessId.restype = wt.DWORD
user32.AttachThreadInput.argtypes = [wt.DWORD, wt.DWORD, wt.BOOL]
user32.AttachThreadInput.restype = wt.BOOL
user32.SendMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
user32.SendMessageW.restype = LRESULT
user32.GetWindowTextW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
user32.GetWindowTextLengthW.argtypes = [wt.HWND]
user32.GetWindowTextLengthW.restype = ctypes.c_int
user32.SetTimer.argtypes = [wt.HWND, ctypes.c_size_t, wt.UINT, ctypes.c_void_p]
user32.KillTimer.argtypes = [wt.HWND, ctypes.c_size_t]
user32.PostQuitMessage.argtypes = [ctypes.c_int]
user32.PeekMessageW.argtypes = [ctypes.POINTER(wt.MSG), wt.HWND, wt.UINT, wt.UINT, wt.UINT]
user32.TranslateMessage.argtypes = [ctypes.POINTER(wt.MSG)]
user32.DispatchMessageW.argtypes = [ctypes.POINTER(wt.MSG)]
user32.DispatchMessageW.restype = LRESULT
user32.DestroyWindow.argtypes = [wt.HWND]
user32.MapVirtualKeyW.argtypes = [wt.UINT, wt.UINT]
user32.MapVirtualKeyW.restype = wt.UINT
user32.keybd_event.argtypes = [wt.BYTE, wt.BYTE, wt.DWORD, ctypes.POINTER(ctypes.c_ulong)]
user32.GetWindowRect.argtypes = [wt.HWND, ctypes.POINTER(wt.RECT)]
user32.SetCursorPos.argtypes = [ctypes.c_int, ctypes.c_int]
user32.mouse_event.argtypes = [wt.DWORD, wt.DWORD, wt.DWORD, wt.DWORD, ctypes.c_size_t]

gdi32.CreateSolidBrush.argtypes = [wt.COLORREF]
gdi32.CreateSolidBrush.restype = wt.HBRUSH

imm32.ImmGetContext.argtypes = [wt.HWND]
imm32.ImmGetContext.restype = wt.HANDLE
imm32.ImmReleaseContext.argtypes = [wt.HWND, wt.HANDLE]
imm32.ImmGetCompositionStringW.argtypes = [wt.HANDLE, wt.DWORD, ctypes.c_void_p, wt.DWORD]
imm32.ImmGetCompositionStringW.restype = ctypes.c_long

WM_DESTROY = 0x0002
WM_CLOSE = 0x0010
WM_TIMER = 0x0113
WM_GETTEXT = 0x000D
WM_GETTEXTLENGTH = 0x000E
WM_SETTEXT = 0x000C
EM_SETSEL = 0x00B1
EM_SETLIMITTEXT = 0x00C5
GCS_COMPSTR = 0x0008

WS_OVERLAPPEDWINDOW = 0x00CF0000
WS_VISIBLE = 0x10000000
WS_CHILD = 0x40000000
WS_VSCROLL = 0x00200000
ES_MULTILINE = 0x0004
ES_AUTOVSCROLL = 0x0040
ES_WANTRETURN = 0x1000
SW_SHOW = 5


class WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", wt.UINT),
        ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wt.HINSTANCE),
        ("hIcon", wt.HICON),
        ("hCursor", wt.HANDLE),
        ("hbrBackground", wt.HBRUSH),
        ("lpszMenuName", wt.LPCWSTR),
        ("lpszClassName", wt.LPCWSTR),
    ]


def pump(milliseconds):
    end = time.time() + milliseconds / 1000.0
    msg = wt.MSG()
    while time.time() < end:
        while user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, 1):
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
        time.sleep(0.005)


class TestWindow:
    def __init__(self, title="简单鹤测试台"):
        self.title = title
        self.hwnd = None
        self.edit = None
        self.background = gdi32.CreateSolidBrush(0x00FFFFFF)
        self._proc = WNDPROC(self._wndproc)
        instance = kernel32.GetModuleHandleW(None)
        wc = WNDCLASSW()
        wc.style = 0x0003
        wc.lpfnWndProc = self._proc
        wc.hInstance = instance
        wc.hbrBackground = self.background
        wc.lpszClassName = "DoubaoNailongTestWindow"
        if not user32.RegisterClassW(ctypes.byref(wc)):
            error = ctypes.get_last_error()
            if error not in (0, 1410):
                raise ctypes.WinError(error)
        self.hwnd = user32.CreateWindowExW(
            0, wc.lpszClassName, title, WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            120, 120, 760, 360, None, None, instance, None,
        )
        if not self.hwnd:
            raise ctypes.WinError(ctypes.get_last_error())
        self.edit = user32.CreateWindowExW(
            0, "EDIT", "", WS_CHILD | WS_VISIBLE | WS_VSCROLL |
            ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN,
            12, 12, 720, 300, self.hwnd, None, instance, None,
        )
        if not self.edit:
            raise ctypes.WinError(ctypes.get_last_error())
        font = gdi32.GetStockObject(17)
        user32.SendMessageW(self.edit, 0x0030, font, 1)
        user32.SendMessageW(self.edit, EM_SETLIMITTEXT, 4096, 0)
        user32.SetTimer(self.hwnd, 1, 100, None)
        pump(200)

    def _wndproc(self, hwnd, message, wparam, lparam):
        if message == WM_TIMER:
            return 0
        if message == WM_CLOSE:
            user32.DestroyWindow(hwnd)
            return 0
        if message == WM_DESTROY:
            user32.PostQuitMessage(0)
            return 0
        return user32.DefWindowProcW(hwnd, message, wparam, lparam)

    def focus(self):
        current_thread = kernel32.GetCurrentThreadId()
        foreground = user32.GetForegroundWindow()
        foreground_thread = user32.GetWindowThreadProcessId(foreground, None)
        target_thread = user32.GetWindowThreadProcessId(self.hwnd, None)
        attached = []
        for thread in (foreground_thread, target_thread):
            if thread and thread != current_thread and thread not in attached:
                if user32.AttachThreadInput(current_thread, thread, True):
                    attached.append(thread)
        try:
            user32.ShowWindow(self.hwnd, SW_SHOW)
            user32.BringWindowToTop(self.hwnd)
            user32.SetForegroundWindow(self.hwnd)
            user32.SetFocus(self.edit)
            time.sleep(0.2)
            user32.SendMessageW(self.edit, EM_SETSEL, 0, 0)
            rect = wt.RECT()
            user32.GetWindowRect(self.edit, ctypes.byref(rect))
            x = (rect.left + rect.right) // 2
            y = (rect.top + rect.bottom) // 2
            user32.SetCursorPos(x, y)
            user32.mouse_event(0x0002, 0, 0, 0, 0)
            user32.mouse_event(0x0004, 0, 0, 0, 0)
        finally:
            for thread in reversed(attached):
                user32.AttachThreadInput(current_thread, thread, False)
        pump(600)
        return (user32.GetForegroundWindow() == self.hwnd and
                user32.GetFocus() == self.edit)

    def text(self):
        length = user32.SendMessageW(self.edit, WM_GETTEXTLENGTH, 0, 0)
        buf = ctypes.create_unicode_buffer(length + 2)
        user32.SendMessageW(self.edit, WM_GETTEXT, length + 1, ctypes.addressof(buf))
        return buf.value

    def composition(self):
        context = imm32.ImmGetContext(self.edit)
        if not context:
            return None
        try:
            size = imm32.ImmGetCompositionStringW(context, GCS_COMPSTR, None, 0)
            if size < 0:
                return None
            buf = ctypes.create_unicode_buffer(size // 2 + 2)
            written = imm32.ImmGetCompositionStringW(
                context, GCS_COMPSTR, ctypes.cast(buf, ctypes.c_void_p), size)
            if written < 0:
                return None
            return buf.value
        finally:
            imm32.ImmReleaseContext(self.edit, context)

    def close(self):
        if self.hwnd:
            user32.KillTimer(self.hwnd, 1)
            user32.DestroyWindow(self.hwnd)
            self.hwnd = None
            pump(100)


def tap(vk, delay=0.10):
    scan = user32.MapVirtualKeyW(vk, 0)
    user32.keybd_event(vk, scan, 0, None)
    time.sleep(0.02)
    user32.keybd_event(vk, scan, 2, None)
    time.sleep(delay)


VK = {chr(c).lower(): c for c in range(ord("A"), ord("Z") + 1)}
VK.update({str(d): ord(str(d)) for d in range(10)})
VK[";"] = 0xBA
VK["'"] = 0xDE


def ensure_chinese():
    state = probe_ime_state.sample()
    if not state["native"]:
        tap(0x10, 0.35)
        pump(600)
        state = probe_ime_state.sample()
    return state


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("code", nargs="?", default="")
    parser.add_argument("--space", action="store_true")
    parser.add_argument("--select", choices=["1", "2", "3", "4"], default=None)
    parser.add_argument("--clear", action="store_true")
    parser.add_argument("--screenshot", default=None)
    parser.add_argument("--settle", type=float, default=1.0)
    parser.add_argument("--delay", type=float, default=0.22)
    parser.add_argument("--pause", type=float, default=0.0)
    parser.add_argument("--key", choices=["equal", "minus", "tab", "pagedown", "pageup",
                                          "caps", "caps2", "numlock"],
                        action="append", default=None)
    parser.add_argument("--code2", default=None)
    parser.add_argument("--code3", default=None)
    parser.add_argument("--caps-before", action="store_true")
    parser.add_argument("--caps-after", action="store_true")
    args = parser.parse_args()

    import activate_doubao
    activate_doubao.main()

    window = TestWindow()
    try:
        if not window.focus():
            raise SystemExit("test window did not become foreground/focused")
        state = ensure_chinese()
        print("focus=0x%X edit=0x%X foreground=0x%X" % (
            window.hwnd, window.edit, user32.GetForegroundWindow()))
        print("ime mode=%s native=%s open=%s" % (
            state["mode"], state["native"], state["open_status"]))
        if not state["native"]:
            raise SystemExit("doubao is not in Chinese mode")
        if args.pause:
            time.sleep(args.pause)
        tap(0x1B, 0.2)
        pump(200)

        if args.clear:
            user32.keybd_event(0x11, 0, 0, None)
            tap(ord("A"), 0.05)
            user32.keybd_event(0x11, 0, 2, None)
            tap(0x2E, 0.1)
        empty = ctypes.create_unicode_buffer("")
        user32.SendMessageW(window.edit, WM_SETTEXT, 0, ctypes.addressof(empty))
        pump(200)
        if args.caps_before:
            tap(0x14, 0.25)
            pump(300)
        for character in args.code:
            vk = VK[character.lower()]
            if character.isupper() and not args.caps_before:
                user32.keybd_event(0x10, 0, 0, None)
                tap(vk, args.delay)
                user32.keybd_event(0x10, 0, 2, None)
            else:
                tap(vk, args.delay)
        pump(400)
        if args.caps_after:
            tap(0x14, 0.25)
            pump(300)
        for key in args.key or []:
            extra = {"equal": 0xBB, "minus": 0xBD, "tab": 0x09,
                     "pagedown": 0x22, "pageup": 0x21, "caps": 0x14,
                     "caps2": 0x14,
                     "numlock": 0x90}[key]
            tap(extra, 0.15)
            pump(300)
            if key == "caps2":
                tap(extra, 0.05)
                pump(300)
        if args.code2:
            for character in args.code2:
                tap(VK[character.lower()], args.delay)
            pump(400)
        print("composition:", repr(window.composition()))
        print("text before commit:", repr(window.text()))
        if args.screenshot:
            try:
                from PIL import ImageGrab
                rect = wt.RECT()
                user32.GetWindowRect(window.hwnd, ctypes.byref(rect))
                image = ImageGrab.grab(bbox=(rect.left, rect.top, rect.right, rect.bottom))
                image.save(args.screenshot)
                print("screenshot:", args.screenshot)
            except Exception as error:
                print("screenshot failed:", error, file=sys.stderr)
        if args.space:
            tap(0x20, 0.1)
        if args.code3:
            for character in args.code3:
                tap(VK[character.lower()], args.delay)
            pump(400)
        if args.select:
            tap(ord(args.select), 0.1)
        pump(int(args.settle * 1000))
        print("composition after:", repr(window.composition()))
        print("text:", repr(window.text()))
        if args.screenshot:
            try:
                from PIL import ImageGrab
                rect = wt.RECT()
                user32.GetWindowRect(window.hwnd, ctypes.byref(rect))
                image = ImageGrab.grab(bbox=(rect.left, rect.top, rect.right, rect.bottom))
                image.save(args.screenshot.replace(".png", "_after.png"))
            except Exception:
                pass
    finally:
        window.close()


if __name__ == "__main__":
    main()
