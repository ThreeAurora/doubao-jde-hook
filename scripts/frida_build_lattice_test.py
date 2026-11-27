# -*- coding: utf-8 -*-
"""Build a real SyllableLattice via 0xE77110 and call ConvertBySysDict."""

import time

import frida


ENGINE = 0x2634C646790

JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const vtable = base.add(0x18B0DC8);
const engine = ptr(%ENGINE%);

function hex(p, size) {
    try {
        return Array.from(new Uint8Array(Memory.readByteArray(p, size)))
            .map(x => x.toString(16).padStart(2, '0')).join(' ');
    } catch (e) { return 'ERR'; }
}

function makeString(text) {
    const s = Memory.alloc(0x20);
    Memory.writeByteArray(s, new Array(0x20).fill(0));
    Memory.writeUtf8String(s, text);
    Memory.writeU64(s.add(0x10), text.length);
    Memory.writeU64(s.add(0x18), 15);
    return s;
}

function dumpCandidates(cand) {
    const begin = (() => { try { return cand.add(0).readPointer(); } catch (e) { return null; } })();
    const end = (() => { try { return cand.add(8).readPointer(); } catch (e) { return null; } })();
    let count = null;
    try { count = end.sub(begin).toInt32() / 8; } catch (e) {}
    const items = [];
    if (begin && end && count > 0 && count < 1000) {
        for (let i = 0; i < Math.min(count, 10); i++) {
            let p;
            try { p = begin.add(i * 8).readPointer(); } catch (e) { continue; }
            const textLen = (() => { try { return p.add(0x248).readU32(); } catch (e) { return 0; } })();
            const textPtr = (() => { try { return p.add(0x198).readPointer(); } catch (e) { return null; } })();
            let text = null;
            try {
                if (textPtr && textLen > 0 && textLen < 128) {
                    text = Memory.readUtf16String(textPtr, textLen);
                }
            } catch (e) {}
            items.push({i, p: p.toString(), text});
        }
    }
    return {count, head: hex(cand, 0x40), items};
}

if (!engine.readPointer().equals(vtable)) {
    send({type: 'bad-engine', actual: engine.readPointer().toString(), expected: vtable.toString()});
} else {
    const getDict = new NativeFunction(base.add(0xECC250), 'pointer', []);
    const build = new NativeFunction(base.add(0xE77110), 'bool',
        ['pointer', 'pointer', 'pointer', 'pointer', 'uint16', 'uint8']);
    const convert = new NativeFunction(base.add(0xEF7490), 'void',
        ['pointer', 'pointer', 'pointer', 'pointer', 'uint8', 'pointer', 'pointer']);
    const dict = getDict();
    const results = [];

    for (const trial of [
        {text: 'shishi', kb: 256},
        {text: 'yidai', kb: 256},
        {text: 'zhuanhua', kb: 256},
        {text: 'shishi', kb: 258},
    ]) {
        const str = makeString(trial.text);
        const latA = Memory.alloc(0x200);
        const latB = Memory.alloc(0x200);
        Memory.writeByteArray(latA, new Array(0x200).fill(0));
        Memory.writeByteArray(latB, new Array(0x200).fill(0));
        let buildOk = false;
        let buildError = null;
        try {
            buildOk = build(latA, str, dict, engine.add(8), trial.kb, 1);
            if (buildOk) build(latB, str, dict, engine.add(8), trial.kb, 1);
        } catch (e) { buildError = String(e); }

        const kb = Memory.alloc(4);
        Memory.writeS32(kb, trial.kb);
        const cand = Memory.alloc(0x40);
        Memory.writeByteArray(cand, new Array(0x40).fill(0));
        const out = Memory.alloc(0x10);
        Memory.writeByteArray(out, new Array(0x10).fill(0));
        let convertError = null;
        if (buildOk) {
            try { convert(engine, kb, latA, latB, 0, cand, out); } catch (e) { convertError = String(e); }
        }
        results.push({trial, buildOk, buildError, convertError, cand: dumpCandidates(cand)});
    }
    send({type: 'lattice-test', engine: engine.toString(), results});
}
"""


def main():
    procs = [p for p in frida.get_local_device().enumerate_processes()
             if p.name.lower() == 'imeservice.exe']
    if not procs:
        raise SystemExit('ImeService not running')
    session = frida.get_local_device().attach(procs[0].pid)
    script = session.create_script(JS.replace('%ENGINE%', hex(ENGINE)))
    script.on('message', lambda m, d: print(m.get('payload', m), flush=True))
    script.load()
    time.sleep(6)
    session.detach()


if __name__ == '__main__':
    main()
