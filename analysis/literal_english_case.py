import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "analysis"))
sys.path.insert(0, str(ROOT / "scripts"))

import activate_doubao
import ime_type_test
import notepad_case
import probe_ime_state


def main():
    activate_doubao.main()
    hwnd, title = ime_type_test.find_window("记事本")
    if hwnd is None:
        hwnd, title = ime_type_test.find_window("Notepad")
    if hwnd is None:
        raise SystemExit("Notepad not found")
    edit = None
    for child, name in notepad_case.children(hwnd):
        if name == "Edit" or "Rich" in name:
            edit = child
            break
    if edit is None or not ime_type_test.force_foreground(hwnd):
        raise SystemExit("Notepad foreground failed")
    time.sleep(0.5)
    state = probe_ime_state.sample()
    if state["native"]:
        notepad_case.tap(0x10, 0.5)
        state = probe_ime_state.sample()
    print("mode", state)
    notepad_case.set_text(edit, "")
    for character in "xo":
        notepad_case.tap(notepad_case.VK[character], 0.25)
    time.sleep(0.5)
    print("text", repr(notepad_case.edit_text(edit)))


if __name__ == "__main__":
    main()
