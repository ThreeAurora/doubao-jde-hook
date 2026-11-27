# -*- coding: utf-8 -*-
"""Try ConvertBySysDict with a fresh CandidateUnique and full-pinyin lattices."""

import time

import frida


JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const vtable = base.add(0x18B0DC8);

const pattern = (() => {
    let s = vtable.toString().slice(2).padStart(16, '0');
    let out = '';
    for (let i = 14; i >= 0; i -= 2) out += s.substr(i, 2) + ' ';
    return out.trim();
})();

let engine = null;
for (const r of Process.enumerateRanges('rw-')) {
    if (r.size > 0x20000000) continue;
    try {
        const matches = Memory.scanSync(r.base, r.size, pattern);
        if (matches.length) { engine = matches[0].address; break; }
    } catch (e) {}
}

function hex(p, size) {
    try {
        return Array.from(new Uint8Array(Memory.readByteArray(p, size)))
            .map(x => x.toString(16).padStart(2, '0')).join(' ');
    } catch (e) { return 'ERR'; }
}

function dumpCandidate(p) {
    const texts = [];
    for (let off = 0; off < 0x100; off += 8) {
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
    return {p: p.toString(), texts, raw: hex(p, 0x80)};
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

    const results = [];
    for (const trial of [
        {text: 'shishi', kb: 256},
        {text: 'shishi', kb: 258},
        {text: 'zhe shi shen me', kb: 256},
        {text: 'zysmm', kb: 256},
        {text: 'vyumm', kb: 256},
    ]) {
        const a = makeLattice(trial.text);
        const b = makeLattice(trial.text);
        const kb = Memory.alloc(4);
        Memory.writeS32(kb, trial.kb);
        const cand = Memory.alloc(0x40);
        Memory.writeByteArray(cand, new Array(0x40).fill(0));
        const out = Memory.alloc(0x10);
        Memory.writeByteArray(out, new Array(0x10).fill(0));
        let error = null;
        try { convert(engine, kb, a.lat, b.lat, 0, cand, out); } catch (e) { error = String(e); }
        const begin = (() => { try { return cand.add(0).readPointer(); } catch (e) { return null; } })();
        const end = (() => { try { return cand.add(8).readPointer(); } catch (e) { return null; } })();
        const count = begin && end ? end.sub(begin).toInt32() / 8 : null;
        const items = [];
        if (begin && end && count > 0 && count < 1000) {
            for (let i = 0; i < Math.min(count, 6); i++) {
                try { items.push(dumpCandidate(begin.add(i * 8).readPointer())); } catch (e) {}
            }
        }
        results.push({trial, aOk: a.ok, bOk: b.ok, count, head: hex(cand, 0x40), items, error});
    }
    send({type: 'fullpinyin', engine: engine.toString(), results});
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
    time.sleep(5)
    session.detach()


if __name__ == '__main__':
    main()
