# -*- coding: utf-8 -*-
"""Call doubao's candidate generator directly, without touching composition."""

import sys
import time

import frida


TEXT = sys.argv[1] if len(sys.argv) > 1 else "nvuzmla"
KEYBOARD = int(sys.argv[2]) if len(sys.argv) > 2 else 256

JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const size = mod.size;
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

    const a = makeLattice(%TEXT%);
    const b = makeLattice(%TEXT%);
    const kb = Memory.alloc(4);
    Memory.writeS32(kb, %KEYBOARD%);
    const cand = engine.add(0x1820);
    const beginSlot = cand.add(0);
    const endSlot = cand.add(8);
    const sizeSlot = cand.add(0x10);
    const out = Memory.alloc(0x200);
    Memory.writeByteArray(out, new Array(0x200).fill(0));
    const before = endSlot.readPointer().sub(beginSlot.readPointer()).toInt32() / 8;
    const sizeBefore = Number(sizeSlot.readU64());
    let error = null;
    try { convert(engine, kb, a.lat, b.lat, 0, cand, out); } catch (e) { error = String(e); }
    const begin = beginSlot.readPointer();
    const end = endSlot.readPointer();
    const after = end.sub(begin).toInt32() / 8;
    const sizeAfter = Number(sizeSlot.readU64());
    const result = {
        type: 'shadow', text: %TEXT%, engine: engine.toString(),
        aOk: a.ok, bOk: b.ok, before, after, sizeBefore, sizeAfter,
        outHex: Array.from(new Uint8Array(Memory.readByteArray(out, 0x40)))
            .map(x => x.toString(16).padStart(2, '0')).join(' '),
        candHex: Array.from(new Uint8Array(Memory.readByteArray(cand, 0x40)))
            .map(x => x.toString(16).padStart(2, '0')).join(' '),
        error, items: []
    };
    try {
        const list = cand.add(0x30).readPointer();
        result.tail = [];
        for (let i = sizeBefore; i < sizeAfter; i++) {
            const p = list.add(i * 8).readPointer();
            const texts = [];
            for (let off = 0; off < 0x60; off += 8) {
                try {
                    const q = p.add(off).readPointer();
                    if (q.compare(ptr('0x10000')) > 0) {
                        const s = Memory.readUtf16String(q, 32);
                        if (s && s.length && /[\u4e00-\u9fff]/.test(s)) texts.push({off, s});
                    }
                } catch (e) {}
            }
            result.tail.push({p: p.toString(), texts});
        }
    } catch (e) { result.tailError = String(e); }
    try {
        for (let i = 0; i < Math.min(after, 12); i++) {
            const p = begin.add(i * 8).readPointer();
            const hex = Array.from(new Uint8Array(Memory.readByteArray(p, 0x60)))
                .map(x => x.toString(16).padStart(2, '0')).join(' ');
            const texts = [];
            for (let off = 0; off < 0x60; off += 8) {
                try {
                    const q = p.add(off).readPointer();
                    if (q.compare(ptr('0x10000')) > 0) {
                        const s = Memory.readUtf16String(q, 32);
                        if (s && s.length) texts.push({off, s});
                    }
                } catch (e) {}
            }
            result.items.push({p: p.toString(), hex, texts});
        }
    } catch (e) { result.readError = String(e); }
    send(result);
}
"""


def main():
    procs = [p for p in frida.get_local_device().enumerate_processes()
             if p.name.lower() == "imeservice.exe"]
    if not procs:
        raise SystemExit("ImeService not running")
    session = frida.get_local_device().attach(procs[0].pid)
    script = session.create_script(
        JS.replace("%TEXT%", repr(TEXT)).replace("%KEYBOARD%", str(KEYBOARD))
    )
    script.on("message", lambda m, d: print(m.get("payload", m)))
    script.load()
    time.sleep(2.5)
    session.detach()


if __name__ == "__main__":
    main()
