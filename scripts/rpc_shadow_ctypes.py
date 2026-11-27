# -*- coding: utf-8 -*-
"""Try an independent full-pinyin RPC session via doubaoime-rpc-new.dll."""

import ctypes
import os
import sys


INSTALL = r"C:\Program Files\DoubaoIME\versions\v1.0.0.23"
os.add_dll_directory(INSTALL)
os.environ["PATH"] = INSTALL + ";" + os.environ.get("PATH", "")

dll = ctypes.WinDLL(os.path.join(INSTALL, "doubaoime-rpc-new.dll"))

dll.RpcPipe_EnsureServerRunning.restype = ctypes.c_int
server = dll.RpcPipe_EnsureServerRunning()
print("server", server, flush=True)
if not server:
    raise SystemExit(1)

pipe_name = b"codex-shadow"
dll.RpcPipe_FocusIn.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
dll.RpcPipe_FocusIn.restype = ctypes.c_int
focus = dll.RpcPipe_FocusIn(pipe_name, b"codex-shadow")
print("focus", focus, flush=True)

dll.RpcPipe_KeyEvent.argtypes = [
    ctypes.c_char_p, ctypes.c_int, ctypes.c_uint64, ctypes.c_char_p,
    ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_ubyte,
    ctypes.c_char_p, ctypes.c_int, ctypes.POINTER(ctypes.c_int),
    ctypes.c_char_p, ctypes.c_int, ctypes.POINTER(ctypes.c_int),
    ctypes.POINTER(ctypes.c_int),
]
dll.RpcPipe_KeyEvent.restype = ctypes.c_int

dll.RpcPipe_GetCandidateListUtf8.argtypes = [
    ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int,
    ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int),
    ctypes.POINTER(ctypes.c_int),
]
dll.RpcPipe_GetCandidateListUtf8.restype = ctypes.c_int

dll.RpcPipe_FocusOut.argtypes = [ctypes.c_char_p]
dll.RpcPipe_FocusOut.restype = ctypes.c_int


def send_text(text):
    commit = ctypes.create_string_buffer(0x400)
    comp = ctypes.create_string_buffer(0x400)
    commit_len = ctypes.c_int(0)
    comp_len = ctypes.c_int(0)
    cursor = ctypes.c_int(0)
    for ch in text:
        key = ord(ch.upper())
        ret = dll.RpcPipe_KeyEvent(pipe_name, key, 0, None, 0, 0, 0, 0, 0,
                                   commit, 0x400, ctypes.byref(commit_len),
                                   comp, 0x400, ctypes.byref(comp_len),
                                   ctypes.byref(cursor))
        print("key", ch, "ret", ret, "commit", commit.value,
              "comp", comp.value, flush=True)

    out = ctypes.create_string_buffer(0x8000)
    sel = ctypes.c_int(0)
    prev = ctypes.c_int(0)
    nxt = ctypes.c_int(0)
    count = dll.RpcPipe_GetCandidateListUtf8(pipe_name, out, 0x8000,
                                             ctypes.byref(sel),
                                             ctypes.byref(prev),
                                             ctypes.byref(nxt))
    print("count", count, "sel", sel.value, "prev", prev.value,
          "next", nxt.value, flush=True)
    print("candidates", out.value, flush=True)


try:
    send_text(sys.argv[1] if len(sys.argv) > 1 else "shishi")
finally:
    print("focusout", dll.RpcPipe_FocusOut(pipe_name), flush=True)
