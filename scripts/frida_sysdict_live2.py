# -*- coding: utf-8 -*-
"""Replay ConvertBySysDict with the engine's real candidate container."""

import sys
import time

import frida


TEXT = sys.argv[1] if len(sys.argv) > 1 else "nihao"

JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const target = base.add(0xEF7490);
const convert = new NativeFunction(target, 'void',
    ['pointer', 'pointer', 'pointer', 'pointer', 'uint8', 'pointer', 'pointer']);
const getDict = new NativeFunction(base.add(0xECC250), 'pointer', []);
const create = new NativeFunction(base.add(0xE759D0), 'bool',
    ['pointer', 'pointer', 'pointer', 'uint8', 'uint16', 'uint8', 'uint8']);
let done = false;

function readText(p) {
    try { return Memory.readUtf16String(p, 24); } catch (e) { return null; }
}

Interceptor.attach(target, {
    onEnter(args) {
        if (done) return;
        done = true;
        const engine = this.context.rcx;
        const kbPtr = this.context.rdx;
        const flag = Memory.readU8(this.context.rsp.add(0x20));

        const text = %TEXT%;
        const dict = getDict();
        const str = Memory.alloc(0x20);
        Memory.writeByteArray(str, new Array(0x20).fill(0));
        Memory.writeUtf8String(str, text);
        Memory.writeU64(str.add(0x10), text.length);
        Memory.writeU64(str.add(0x18), 15);
        const latA = Memory.alloc(0x200);
        const latB = Memory.alloc(0x200);
        Memory.writeByteArray(latA, new Array(0x200).fill(0));
        Memory.writeByteArray(latB, new Array(0x200).fill(0));
        const a = create(latA, str, dict, 0, 0, 1, 0);
        const b = create(latB, str, dict, 0, 0, 1, 0);

        const cand = engine.add(0x1820);
        const before = cand.add(8).readPointer();
        const beforeEnd = cand.add(0x10).readPointer();
        const out = Memory.alloc(0x10);
        Memory.writeByteArray(out, new Array(0x10).fill(0));
        let error = null;
        try {
            convert(engine, kbPtr, latA, latB, flag, cand, out);
        } catch (e) { error = String(e); }
        const after = cand.add(8).readPointer();
        const afterEnd = cand.add(0x10).readPointer();

        send({
            type: 'live2',
            text,
            a, b,
            flag,
            kb: (() => { try { return Memory.readS32(kbPtr); } catch (e) { return null; } })(),
            beforeDelta: beforeEnd.sub(before).toInt32(),
            afterDelta: afterEnd.sub(after).toInt32(),
            outValue: (() => { try { return Memory.readU32(out); } catch (e) { return null; } })(),
            error,
        });
    }
});
send({type: 'ready'});
"""


def main():
    seconds = float(sys.argv[2]) if len(sys.argv) > 2 else 60.0
    procs = [p for p in frida.get_local_device().enumerate_processes()
             if p.name.lower() == 'imeservice.exe']
    if not procs:
        raise SystemExit('ImeService not running')
    session = frida.get_local_device().attach(procs[0].pid)
    script = session.create_script(JS.replace("%TEXT%", repr(TEXT)))
    script.on("message", lambda m, d: print(m.get("payload", m)))
    script.load()
    print(f"[live2] attached pid={procs[0].pid}")
    time.sleep(seconds)
    session.detach()
    print("[live2] detached")


if __name__ == "__main__":
    main()
