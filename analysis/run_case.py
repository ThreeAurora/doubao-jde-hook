import argparse
import ctypes
import ctypes.wintypes as wt
import pathlib
import subprocess
import sys
import time


ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ime_type_test

ime_type_test.VK[";"] = 0xBA
ime_type_test.VK["'"] = 0xDE


user32 = ctypes.WinDLL("user32", use_last_error=True)
user32.GetForegroundWindow.restype = wt.HWND


def tap(vk, delay=0.12):
    scan = user32.MapVirtualKeyW(vk, 0)
    user32.keybd_event(vk, scan, 0, None)
    time.sleep(delay)
    user32.keybd_event(vk, scan, 2, None)
    time.sleep(delay)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("code")
    parser.add_argument("--space", action="store_true")
    parser.add_argument("--title", default="记事本")
    args = parser.parse_args()

    subprocess.run(
        [sys.executable, str(ROOT / "analysis" / "activate_doubao.py")],
        check=True,
    )
    hwnd, title = ime_type_test.find_window(args.title)
    if hwnd is None:
        hwnd, title = ime_type_test.find_window("Notepad")
    if hwnd is None:
        raise SystemExit("target window not found")
    if not ime_type_test.force_foreground(hwnd):
        raise SystemExit("target window did not become foreground")
    time.sleep(0.5)
    if user32.GetForegroundWindow() != hwnd:
        raise SystemExit("target window is not foreground; refusing to type")
    tap(0x1B)
    user32.keybd_event(0x11, 0, 0, None)
    tap(ord("A"))
    user32.keybd_event(0x11, 0, 2, None)
    tap(0x2E)
    for character in args.code:
        tap(ime_type_test.VK[character.lower()], 0.25)
    time.sleep(0.8)
    if args.space:
        tap(0x20, 0.2)
    time.sleep(0.8)
    print(f"target=0x{hwnd:X} title={title!r} foreground=0x{user32.GetForegroundWindow():X}")


if __name__ == "__main__":
    main()
