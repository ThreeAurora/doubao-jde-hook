# -*- coding: utf-8 -*-
"""Replay ConvertBySysDict with the exact lattices captured from a real call.

If the replay also produces candidates, the function is self-contained and can
be driven on demand. If not, it depends on engine state and needs another route.
"""

import sys
import time

import frida


JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const target = base.add(0xEF7490);
const convert = new NativeFunction(target, 'void',
    ['pointer', 'pointer', 'pointer', 'pointer', 'uint8', 'pointer', 'pointer']);
let done = false;

function hex(p, size) {
    try {
        const raw = Memory.readByteArray(p, size);
        return Array.from(new Uint8Array(raw))
            .map(x => x.toString(16).padStart(2, '0')).join(' ');
    } catch (e) { return null; }
}

function vecCount(p) {
    try {
        const begin = p.add(8).readPointer();
        const end = p.add(0x10).readPointer();
        return end.sub(begin).toInt32() / 8;
    } catch (e) { return null; }
}

function dumpItems(p, limit) {
    const out = [];
    try {
        const begin = p.add(8).readPointer();
        for (let i = 0; i < limit; i++) {
            const q = begin.add(i * 8).readPointer();
            out.push({ptr: q.toString(), head: hex(q, 0x80)});
        }
    } catch (e) { out.push({error: String(e)}); }
    return out;
}

Interceptor.attach(target, {
    onEnter(args) {
        if (done) return;
        this.engine = this.context.rcx;
        this.kbPtr = this.context.rdx;
        this.latA = this.context.r8;
        this.latB = this.context.r9;
        this.flag = Memory.readU8(this.context.rsp.add(0x20));
        this.cand = Memory.readPointer(this.context.rsp.add(0x28));
        this.outPtr = Memory.readPointer(this.context.rsp.add(0x30));
        this.savedA = hex(this.latA, 0x200);
        this.savedB = hex(this.latB, 0x200);
    },
    onLeave(retval) {
        if (done) return;
        done = true;
        const original = {
            kb: (() => { try { return Memory.readS32(this.kbPtr); } catch (e) { return null; } })(),
            flag: this.flag,
            count: vecCount(this.cand),
            items: dumpItems(this.cand, 4),
        };

        // Replay with fresh buffers and the same lattices.
        const latA = Memory.alloc(0x200);
        const latB = Memory.alloc(0x200);
        Memory.writeByteArray(latA, this.savedA.match(/../g).map(x => parseInt(x, 16)));
        Memory.writeByteArray(latB, this.savedB.match(/../g).map(x => parseInt(x, 16)));
        const cand = Memory.alloc(0x40);
        Memory.writeByteArray(cand, new Array(0x40).fill(0));
        const out = Memory.alloc(0x10);
        Memory.writeByteArray(out, new Array(0x10).fill(0));
        let error = null;
        try {
            convert(this.engine, this.kbPtr, latA, latB, this.flag, cand, out);
        } catch (e) { error = String(e); }

        send({
            type: 'replay',
            original,
            replay: {
                kb: (() => { try { return Memory.readS32(this.kbPtr); } catch (e) { return null; } })(),
                flag: this.flag,
                count: vecCount(cand),
                outValue: (() => { try { return Memory.readU32(out); } catch (e) { return null; } })(),
                items: dumpItems(cand, 4),
                error,
            },
        });
    }
});
send({type: 'ready'});
"""


def main():
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 40.0
    procs = [p for p in frida.get_local_device().enumerate_processes()
             if p.name.lower() == 'imeservice.exe']
    if not procs:
        raise SystemExit('ImeService not running')
    session = frida.get_local_device().attach(procs[0].pid)
    script = session.create_script(JS)
    script.on("message", lambda m, d: print(m.get("payload", m)))
    script.load()
    print(f"[replay] attached pid={procs[0].pid}, running {seconds:.0f}s")
    time.sleep(seconds)
    session.detach()
    print("[replay] detached")


if __name__ == "__main__":
    main()
