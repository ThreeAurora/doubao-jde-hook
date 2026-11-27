# -*- coding: utf-8 -*-
"""Can one RPC hook call inject several letters and have doubao compose them?"""

import sys
import time

import frida


PID = int(sys.argv[1]) if len(sys.argv) > 1 else 3196
TEXT = sys.argv[2] if len(sys.argv) > 2 else "shishi"
SECONDS = float(sys.argv[3]) if len(sys.argv) > 3 else 25.0

JS = r"""
const keyEvent = Module.getExportByName('doubaoime-rpc-new.dll', 'RpcPipe_KeyEvent');
const getComp = Module.getExportByName('doubaoime-rpc-new.dll', 'RpcPipe_GetCompTextUtf8');
const getCand = Module.getExportByName('doubaoime-rpc-new.dll', 'RpcPipe_GetCandidateListUtf8');
const call = new NativeFunction(keyEvent, 'int',
    ['pointer', 'int', 'uint64', 'pointer', 'int', 'int', 'int', 'int', 'uint8',
     'pointer', 'int', 'pointer', 'pointer', 'int', 'pointer', 'pointer']);
const readComp = new NativeFunction(getComp, 'int', ['pointer', 'pointer', 'int', 'pointer']);
const readCand = new NativeFunction(getCand, 'int',
    ['pointer', 'pointer', 'int', 'pointer', 'pointer', 'pointer']);

let pipe = null;
for (const name of ['RpcPipe_KeyEvent', 'RpcPipe_GetCandidateListUtf8',
                    'RpcPipe_GetCompTextUtf8', 'RpcPipe_GetCommitTextUtf8',
                    'RpcPipe_KeyDown']) {
    try {
        const fn = Module.getExportByName('doubaoime-rpc-new.dll', name);
        Interceptor.attach(fn, {
            onEnter(args) { if (!pipe) pipe = args[0]; }
        });
    } catch (e) {}
}
send({type: 'ready'});

let attempts = 0;
const poll = setInterval(() => {
    attempts++;
    if (!pipe) {
        if (attempts > 150) {
            clearInterval(poll);
            send({type: 'no-pipe'});
        }
        return;
    }
    clearInterval(poll);
    // Let the real keystroke finish before injecting.
    setTimeout(run, 400);
}, 100);

function run() {
    const text = %TEXT%;
    const commit = Memory.alloc(0x400);
    const comp = Memory.alloc(0x400);
    const commitLen = Memory.alloc(4);
    const compLen = Memory.alloc(4);
    const cursor = Memory.alloc(4);
    const steps = [];

    for (let i = 0; i < text.length; i++) {
        const ch = text[i];
        if (ch === "'") continue;
        const vk = ch.toUpperCase().charCodeAt(0);
        Memory.writeByteArray(commit, new Array(0x400).fill(0));
        Memory.writeByteArray(comp, new Array(0x400).fill(0));
        Memory.writeS32(commitLen, 0);
        Memory.writeS32(compLen, 0);
        Memory.writeS32(cursor, 0);
        const ret = call(pipe, vk, 0, ptr(0), 0, 0, 0, 0, 0,
                         commit, 0x400, commitLen, comp, 0x400, compLen, cursor);
        steps.push({ch, ret, comp: Memory.readUtf8String(comp), commit: Memory.readUtf8String(commit)});
    }

    const outComp = Memory.alloc(0x400);
    const cur = Memory.alloc(4);
    Memory.writeByteArray(outComp, new Array(0x400).fill(0));
    const compRet = readComp(pipe, outComp, 0x400, cur);

    const outCand = Memory.alloc(0x4000);
    const sel = Memory.alloc(4);
    const prev = Memory.alloc(4);
    const next = Memory.alloc(4);
    Memory.writeByteArray(outCand, new Array(0x4000).fill(0));
    const candRet = readCand(pipe, outCand, 0x4000, sel, prev, next);

    send({
        type: 'inject',
        text,
        steps,
        compRet,
        finalComp: Memory.readUtf8String(outComp),
        candRet,
        cand: Memory.readUtf8String(outCand),
    });
}
"""


def main():
    session = frida.get_local_device().attach(PID)
    script = session.create_script(JS.replace("%TEXT%", repr(TEXT)))
    script.on("message", lambda m, d: print(m.get("payload", m)))
    script.load()
    print(f"[inject] pid={PID} text={TEXT!r}")
    time.sleep(SECONDS)
    session.detach()
    print("[inject] detached")


if __name__ == "__main__":
    main()
