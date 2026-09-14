# -*- coding: utf-8 -*-
"""探针：能不能查到前台窗口的真实 IME 中英态？

早期挂接（v3.x）靠这条路在"裁决键"上判断该不该介入：
    hwnd = GetForegroundWindow()
    tid  = GetWindowThreadProcessId(hwnd)
    hkl  = GetKeyboardLayout(tid)              # 低字 0x0804 = 中文(简体)
    ime  = ImmGetDefaultIMEWnd(hwnd)
    mode = SendMessageTimeoutW(ime, WM_IME_CONTROL, IMC_GETCONVERSIONMODE, ...)
    IME_CMODE_NATIVE(0x01) 置位 = 中文

本脚本把每一步的原始返回值打出来，方便判断哪一步在豆包（TSF 输入法）上失效。
用法（在目标窗口保持前台的情况下运行）：
    python probe_ime_state.py [秒数]
运行期间请切到要测的那个窗口（比如豆包激活的任何编辑框）并打几个字。
"""
import ctypes
import ctypes.wintypes as w
import sys
import time

user32 = ctypes.WinDLL("user32", use_last_error=True)
imm32 = ctypes.WinDLL("imm32", use_last_error=True)

user32.GetForegroundWindow.restype = w.HWND
user32.GetWindowThreadProcessId.argtypes = [w.HWND, ctypes.POINTER(w.DWORD)]
user32.GetWindowThreadProcessId.restype = w.DWORD
user32.GetKeyboardLayout.argtypes = [w.DWORD]
user32.GetKeyboardLayout.restype = ctypes.c_size_t
user32.SendMessageTimeoutW.argtypes = [w.HWND, w.UINT, ctypes.c_size_t, ctypes.c_ssize_t,
                                       w.UINT, w.UINT, ctypes.POINTER(ctypes.c_ssize_t)]
user32.SendMessageTimeoutW.restype = ctypes.c_ssize_t
user32.GetClassNameW.argtypes = [w.HWND, w.LPWSTR, ctypes.c_int]
imm32.ImmGetDefaultIMEWnd.argtypes = [w.HWND]
imm32.ImmGetDefaultIMEWnd.restype = w.HWND

WM_IME_CONTROL = 0x021
IMC_GETCONVERSIONMODE = 0x001
IMC_GETOPENSTATUS = 0x005
IME_CMODE_NATIVE = 0x0001
IME_CMODE_ALPHANUMERIC = 0x0000
SMTO_ABORTIFHUNG = 0x0002


def cls(hwnd):
    buf = ctypes.create_unicode_buffer(256)
    user32.GetClassNameW(hwnd, buf, 256)
    return buf.value


def sample():
    errs = {}
    hwnd = user32.GetForegroundWindow()
    pid = w.DWORD()
    tid = user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    hkl = user32.GetKeyboardLayout(tid)
    lang = hkl & 0xFFFF
    ime_wnd = imm32.ImmGetDefaultIMEWnd(hwnd)

    out = ctypes.c_ssize_t(0)
    mode_r = user32.SendMessageTimeoutW(ime_wnd, WM_IME_CONTROL, IMC_GETCONVERSIONMODE,
                                        0, SMTO_ABORTIFHUNG, 80, ctypes.byref(out))
    mode = out.value
    out2 = ctypes.c_ssize_t(0)
    open_r = user32.SendMessageTimeoutW(ime_wnd, WM_IME_CONTROL, IMC_GETOPENSTATUS,
                                        0, SMTO_ABORTIFHUNG, 80, ctypes.byref(out2))
    opened = out2.value

    return dict(hwnd=hwnd, cls=cls(hwnd), tid=tid, hkl=hkl, lang=hex(lang),
                ime_wnd=ime_wnd, mode_ret=mode_r, mode=hex(mode & 0xFFFF),
                native=bool(mode & IME_CMODE_NATIVE),
                open_ret=open_r, open_status=hex(opened & 0xFFFF),
                err=errs)


def main():
    secs = float(sys.argv[1]) if len(sys.argv) > 1 else 20.0
    print("采样 %.0f 秒；请切到目标窗口打字（中英各切一次，方便对照）" % secs)
    print("%-8s %-24s %-8s %-8s %-10s %-6s %-8s %-6s" %
          ("hwnd", "class", "tid", "hkl", "lang", "mode", "native", "open"))
    t0 = time.time()
    last = None
    while time.time() - t0 < secs:
        s = sample()
        key = (s["hwnd"], s["mode"], s["open_status"], s["lang"])
        if key != last:
            last = key
            print("0x%08x %-24s %-8d 0x%08x %-8s %-6s %-8s %-6s" %
                  (s["hwnd"] or 0, s["cls"][:24], s["tid"], s["hkl"], s["lang"],
                   str(s["mode"]), str(s["native"]), str(s["open_status"])))
        time.sleep(0.12)
    print("结束")


if __name__ == "__main__":
    main()
