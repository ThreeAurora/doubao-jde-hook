# -*- coding: utf-8 -*-
"""Drive the host RPC with an arbitrary string and record the candidates."""

import sys
import time

import frida


PID = int(sys.argv[1]) if len(sys.argv) > 1 else 3196
TEXT = sys.argv[2] if len(sys.argv) > 2 else "nizheshizaiganshenme"
SECONDS = float(sys.argv[3]) if len(sys.argv) > 3 else 20.0

JS = r"""
const keyEvent = Module.getExportByName('doubaoime-rpc-new.dll', 'RpcPipe_KeyEvent');
const getCand = Module.getExportByName('doubaoime-rpc-new.dll', 'RpcPipe_GetCandidateListUtf8');
const call = new NativeFunction(keyEvent, 'int',
    ['pointer', 'int', 'uint64', 'pointer', 'int', 'int', 'int', 'int', 'uint8',
     'pointer', 'int', 'pointer', 'pointer', 'int', 'pointer', 'pointer']);
const readCand = new NativeFunction(getCand, 'int',
    ['pointer', 'pointer', 'int', 'pointer', 'pointer', 'pointer']);

let pipe = null;
Interceptor.attach(keyEvent, {
    onEnter(args) { if (!pipe) pipe = args[0]; }
});
send({type: 'ready'});

setTimeout(() => {
    if (!pipe) { send({type: 'no-pipe'}); return; }
    const text = %TEXT%;
    const commit = Memory.alloc(0x400);
    const comp = Memory.alloc(0x400);
    const commitLen = Memory.alloc(4);
    const compLen = Memory.alloc(4);
    const cursor = Memory.alloc(4);
    const steps = [];
    for (let i = 0; i < text.length; i++) {
        const ch = text.charCodeAt(i);
        Memory.writeByteArray(commit, new Array(0x400).fill(0));
        Memory.writeByteArray(comp, new Array(0x400).fill(0));
        Memory.writeS32(commitLen, 0);
        Memory.writeS32(compLen, 0);
        Memory.writeS32(cursor, 0);
        const ret = call(pipe, ch - 32, 0, ptr(0), 0, 0, 0, 0, 0,
                         commit, 0x400, commitLen, comp, 0x400, compLen, cursor);
        steps.push({
            key: String.fromCharCode(ch),
            ret,
            commit: Memory.readUtf8String(commit),
            comp: Memory.readUtf8String(comp),
            compLen: Memory.readS32(compLen),
        });
    }
    const out = Memory.alloc(0x4000);
    const sel = Memory.alloc(4);
    const prev = Memory.alloc(4);
    const next = Memory.alloc(4);
    Memory.writeByteArray(out, new Array(0x4000).fill(0));
    const n = readCand(pipe, out, 0x4000, sel, prev, next);
    send({
        type: 'inject',
        text,
        steps,
        candRet: n,
        cand: Memory.readUtf8String(out),
    });
}, 1200);
"""


def on_message(message, data):
    if message.get("type") == "error":
        print("[JS ERROR]", message.get("description"))
    else:
        print(message.get("payload", message))


def main():
    session = frida.get_local_device().attach(PID)
    script = session.create_script(JS.replace("%TEXT%", repr(TEXT)))
    script.on("message", on_message)
    script.load()
    print(f"[inject] attached pid={PID}, text={TEXT!r}")
    time.sleep(SECONDS)
    session.detach()
    print("[inject] detached")


if __name__ == "__main__":
    main()
