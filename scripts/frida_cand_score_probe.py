# -*- coding: utf-8 -*-
"""Dump CandidateInner fields and look for score/weight-like floats."""

import time

import frida


JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const vtable = base.add(0x18B0DC8);

const hex = vtable.toString().slice(2).padStart(16, '0');
let pattern = '';
for (let i = 14; i >= 0; i -= 2) pattern += hex.substr(i, 2) + ' ';
pattern = pattern.trim();

let engine = null;
for (const r of Process.enumerateRanges('rw-')) {
    if (r.size > 0x20000000) continue;
    try {
        const matches = Memory.scanSync(r.base, r.size, pattern);
        if (matches.length) { engine = matches[0].address; break; }
    } catch (e) {}
}

function hexDump(p, size) {
    try {
        return Array.from(new Uint8Array(Memory.readByteArray(p, size)))
            .map(x => x.toString(16).padStart(2, '0')).join(' ');
    } catch (e) { return 'ERR'; }
}

function dumpCandidate(p) {
    const size = 0x100;
    let raw;
    try { raw = Memory.readByteArray(p, size); } catch (e) {
        return {ptr: p.toString(), error: String(e)};
    }
    const view = new DataView(raw);
    const floats = [];
    const doubles = [];
    for (let off = 0; off + 4 <= size; off += 4) {
        const f = view.getFloat32(off, true);
        if (Number.isFinite(f) && Math.abs(f) > 1e-8 && Math.abs(f) < 1e7) {
            floats.push({off: '0x' + off.toString(16), f});
        }
    }
    for (let off = 0; off + 8 <= size; off += 8) {
        const d = view.getFloat64(off, true);
        if (Number.isFinite(d) && Math.abs(d) > 1e-8 && Math.abs(d) < 1e12) {
            doubles.push({off: '0x' + off.toString(16), d});
        }
    }
    const texts = [];
    for (let off = 0; off < size; off += 8) {
        try {
            const q = p.add(off).readPointer();
            if (q.compare(ptr('0x10000')) > 0) {
                const s = Memory.readUtf16String(q, 64);
                if (s && s.length && /[\u4e00-\u9fff]/.test(s)) {
                    texts.push({off: '0x' + off.toString(16), s});
                }
            }
        } catch (e) {}
    }
    const ints = [];
    for (let off = 0; off + 4 <= size; off += 4) {
        try {
            const v = view.getInt32(off, true);
            if (v !== 0 && Math.abs(v) < 1000000) ints.push({off: '0x' + off.toString(16), v});
        } catch (e) {}
    }
    return {ptr: p.toString(), texts, floats, doubles, ints, raw: hexDump(p, 0x80)};
}

if (!engine) {
    send({type: 'no-engine'});
} else {
    const getDict = new NativeFunction(base.add(0xECC250), 'pointer', []);
    const create = new NativeFunction(base.add(0xE759D0), 'bool',
        ['pointer', 'pointer', 'pointer', 'uint8', 'uint16', 'uint8', 'uint8']);
    const convert = new NativeFunction(base.add(0xEF7490), 'void',
        ['pointer', 'pointer', 'pointer', 'pointer', 'uint8', 'pointer', 'pointer']);
    const dict = getDict();

    function makeLattice(text) {
        const str = Memory.alloc(0x20);
        Memory.writeByteArray(str, new Array(0x20).fill(0));
        Memory.writeUtf8String(str, text);
        Memory.writeU64(str.add(0x10), text.length);
        Memory.writeU64(str.add(0x18), 15);
        const lat = Memory.alloc(0x200);
        Memory.writeByteArray(lat, new Array(0x200).fill(0));
        return {lat, ok: create(lat, str, dict, 0, 0, 1, 0)};
    }

    const shared = engine.add(0x1820);
    const countFn = new NativeFunction(base.add(0x1053FC0), 'uint64', ['pointer']);
    const trials = [
        {text: 'nihao', kb: 256},
        {text: 'shishi', kb: 256},
        {text: 'nzhshzmla', kb: 256},
        {text: 'zysmm', kb: 256},
        {text: 'vyumm', kb: 256},
        {text: 'uiui', kb: 256},
        {text: 'uiui', kb: 258},
    ];
    const results = [];
    for (const trial of trials) {
        const a = makeLattice(trial.text);
        const b = makeLattice(trial.text);
        const kb = Memory.alloc(4);
        Memory.writeS32(kb, trial.kb);
        const out = Memory.alloc(0x200);
        Memory.writeByteArray(out, new Array(0x200).fill(0));
        const cand = shared;
        const begin0 = cand.add(0).readPointer();
        const end0 = cand.add(8).readPointer();
        const cap0 = cand.add(0x10).readPointer();
        const before = end0.sub(begin0).toInt32() / 8;
        const beforeCount = (() => { try { return Number(countFn(cand)); } catch (e) { return null; } })();
        let error = null;
        try { convert(engine, kb, a.lat, b.lat, 0, cand, out); } catch (e) { error = String(e); }
        const begin1 = cand.add(0).readPointer();
        const end1 = cand.add(8).readPointer();
        const cap1 = cand.add(0x10).readPointer();
        const after = end1.sub(begin1).toInt32() / 8;
        const afterCount = (() => { try { return Number(countFn(cand)); } catch (e) { return null; } })();
        const items = [];
        for (let i = Math.max(0, before); i < Math.min(after, before + 8); i++) {
            try {
                const p = begin1.add(i * 8).readPointer();
                items.push(dumpCandidate(p));
            } catch (e) {}
        }
        results.push({trial, aOk: a.ok, bOk: b.ok, before, after, error,
                      beforeCount, afterCount,
                      head0: hexDump(cand, 0x20), head1: hexDump(cand, 0x20),
                      cap0: cap0.toString(), cap1: cap1.toString(),
                      items});
    }
    send({type: 'probe', engine: engine.toString(), results});
}
"""


def main():
    procs = [p for p in frida.get_local_device().enumerate_processes()
             if p.name.lower() == 'imeservice.exe']
    if not procs:
        raise SystemExit('ImeService not running')
    session = frida.get_local_device().attach(procs[0].pid)
    script = session.create_script(JS)
    script.on('message', lambda m, d: print(m.get('payload', m), flush=True))
    script.load()
    time.sleep(4)
    session.detach()


if __name__ == '__main__':
    main()
