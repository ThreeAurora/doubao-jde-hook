# -*- coding: utf-8 -*-
"""Compare candidate output for double-pinyin keys vs full-pinyin spelling."""

import sys
import time

import frida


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

function makeLattice(text, dict) {
    const str = Memory.alloc(0x20);
    Memory.writeByteArray(str, new Array(0x20).fill(0));
    Memory.writeUtf8String(str, text);
    Memory.writeU64(str.add(0x10), text.length);
    Memory.writeU64(str.add(0x18), 15);
    const lat = Memory.alloc(0x200);
    Memory.writeByteArray(lat, new Array(0x200).fill(0));
    const ok = create(lat, str, dict, 0, 0, 1, 0);
    return {lat, ok};
}

Interceptor.attach(target, {
    onEnter(args) {
        if (done) return;
        done = true;
        const engine = this.context.rcx;
        const dict = getDict();
        const results = [];
        for (const trial of [
            {text: 'uiuizi', kb: 0},
            {text: 'shishizi', kb: 256},
            {text: 'uiui', kb: 0},
            {text: 'shishi', kb: 256},
        ]) {
            const a = makeLattice(trial.text, dict);
            const b = makeLattice(trial.text, dict);
            const kb = Memory.alloc(4);
            Memory.writeS32(kb, trial.kb);
            const cand = Memory.alloc(0x40);
            Memory.writeByteArray(cand, new Array(0x40).fill(0));
            const out = Memory.alloc(0x10);
            Memory.writeByteArray(out, new Array(0x10).fill(0));
            let error = null;
            try {
                convert(engine, kb, a.lat, b.lat, 0, cand, out);
            } catch (e) { error = String(e); }
            results.push({
                text: trial.text,
                kb: trial.kb,
                aOk: a.ok,
                count: (() => { try { return cand.add(0x10).readS32(); } catch (e) { return null; } })(),
                outValue: (() => { try { return out.readU32(); } catch (e) { return null; } })(),
                error,
            });
        }
        send({type: 'compare', results});
    }
});
send({type: 'ready'});
"""


def main():
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 60.0
    procs = [p for p in frida.get_local_device().enumerate_processes()
             if p.name.lower() == 'imeservice.exe']
    if not procs:
        raise SystemExit('ImeService not running')
    session = frida.get_local_device().attach(procs[0].pid)
    script = session.create_script(JS)
    script.on("message", lambda m, d: print(m.get("payload", m)))
    script.load()
    print(f"[compare] attached pid={procs[0].pid}")
    time.sleep(seconds)
    session.detach()
    print("[compare] detached")


if __name__ == "__main__":
    main()
