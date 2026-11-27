# -*- coding: utf-8 -*-
"""Call ConvertBySysDict on the engine's shared CandidateUnique and diff texts."""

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

function texts(p, count) {
    const begin = p.add(0).readPointer();
    const end = p.add(8).readPointer();
    const n = Math.min(end.sub(begin).toInt32() / 8, count);
    const out = [];
    for (let i = 0; i < n; i++) {
        const item = begin.add(i * 8).readPointer();
        const found = [];
        for (let off = 0; off < 0x120; off += 8) {
            try {
                const q = item.add(off).readPointer();
                if (q.compare(ptr('0x10000')) > 0) {
                    const s = Memory.readUtf16String(q, 64);
                    if (s && s.length && /[\u4e00-\u9fff]/.test(s)) {
                        found.push({off: '0x' + off.toString(16), s});
                    }
                }
            } catch (e) {}
        }
        out.push({i, p: item.toString(), found, raw: hex(item, 0x60)});
    }
    return out;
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
    const shared = engine.add(0x1820);
    const before = texts(shared, 6);
    const beforeHead = hex(shared, 0x40);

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

    const a = makeLattice('shishi');
    const b = makeLattice('shishi');
    const kb = Memory.alloc(4);
    Memory.writeS32(kb, 256);
    const out = Memory.alloc(0x10);
    Memory.writeByteArray(out, new Array(0x10).fill(0));
    let error = null;
    try { convert(engine, kb, a.lat, b.lat, 0, shared, out); } catch (e) { error = String(e); }
    const after = texts(shared, 6);
    send({type: 'shared-convert', engine: engine.toString(), before, after,
          beforeHead, afterHead: hex(shared, 0x40), error});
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
