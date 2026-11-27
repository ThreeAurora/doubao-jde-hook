import argparse
import ctypes
import ctypes.wintypes as wt
import subprocess
import sys
import time


ROOT = __import__("pathlib").Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ime_type_test
import probe_ime_state


user32 = ctypes.WinDLL("user32", use_last_error=True)
user32.GetForegroundWindow.restype = wt.HWND


def tap_shift():
    user32.keybd_event(0x10, 0, 0, None)
    time.sleep(0.08)
    user32.keybd_event(0x10, 0, 2, None)
    time.sleep(0.3)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["chinese", "english"])
    args = parser.parse_args()
    subprocess.run(
        [sys.executable, str(ROOT / "analysis" / "activate_doubao.py")],
        check=True,
    )
    hwnd, _ = ime_type_test.find_window("记事本")
    if hwnd is None:
        hwnd, _ = ime_type_test.find_window("Notepad")
    if hwnd is None or not user32.SetForegroundWindow(hwnd):
        raise SystemExit("Notepad foreground failed")
    time.sleep(0.4)
    desired = args.mode == "chinese"
    for _ in range(2):
        if bool(probe_ime_state.sample()["native"]) == desired:
            break
        tap_shift()
    state = probe_ime_state.sample()
    print(f"mode={args.mode} native={state['native']} mode_raw={state['mode']}")
    if bool(state["native"]) != desired:
        raise SystemExit("IME mode did not change")


if __name__ == "__main__":
    main()
