# -*- coding: utf-8 -*-
"""Capture the live engine from a real call, then replay with a full-pinyin lattice."""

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

function vecCount(p) {
    try {
        const b = p.add(8).readPointer();
        const e = p.add(0x10).readPointer();
        return e.sub(b).toInt32() / 8;
    } catch (err) { return null; }
}

function dumpStrings(p, limit) {
    const out = [];
    try {
        const begin = p.add(8).readPointer();
        for (let i = 0; i < limit; i++) {
            const q = begin.add(i * 8).readPointer();
            const found = [];
            for (let off = 0; off < 0x80; off += 8) {
                try {
                    const s = q.add(off).readPointer();
                    if (s.compare(ptr('0x10000')) > 0) {
                        const t = Memory.readUtf16String(s, 24);
                        if (t && t.length) found.push(t);
                    }
                } catch (e) {}
            }
            out.push(found);
        }
    } catch (err) { out.push([String(err)]); }
    return out;
}

Interceptor.attach(target, {
    onEnter(args) {
        if (done) return;
        this.engine = this.context.rcx;
        this.kbPtr = this.context.rdx;
        this.flag = Memory.readU8(this.context.rsp.add(0x20));
        this.cand = Memory.readPointer(this.context.rsp.add(0x28));
    },
    onLeave(retval) {
        if (done) return;
        done = true;

        const text = %TEXT%;
        const dict = getDict();
        const str = Memory.alloc(0x20);
        Memory.writeByteArray(str, new Array(0x20).fill(0));
        Memory.writeUtf8String(str, text);
        Memory.writeU64(str.add(0x10), text.length);
        Memory.writeU64(str.add(0x18), 15);

        function makeLattice() {
            const lat = Memory.alloc(0x200);
            Memory.writeByteArray(lat, new Array(0x200).fill(0));
            const ok = create(lat, str, dict, 0, 0, 1, 0);
            return {lat, ok};
        }

        const a = makeLattice();
        const b = makeLattice();
        const cand = Memory.alloc(0x40);
        Memory.writeByteArray(cand, new Array(0x40).fill(0));
        const out = Memory.alloc(0x10);
        Memory.writeByteArray(out, new Array(0x10).fill(0));
        let error = null;
        try {
            convert(this.engine, this.kbPtr, a.lat, b.lat, this.flag, cand, out);
        } catch (e) { error = String(e); }

        send({
            type: 'pinyin-replay',
            text,
            engine: this.engine.toString(),
            flag: this.flag,
            kb: (() => { try { return Memory.readS32(this.kbPtr); } catch (e) { return null; } })(),
            aOk: a.ok,
            bOk: b.ok,
            count: vecCount(cand),
            strings: dumpStrings(cand, 5),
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
    print(f"[pinyin] attached pid={procs[0].pid}, waiting {seconds:.0f}s for a real call")
    time.sleep(seconds)
    session.detach()
    print("[pinyin] detached")


if __name__ == "__main__":
    main()
