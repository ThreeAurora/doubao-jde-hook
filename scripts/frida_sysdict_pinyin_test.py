# -*- coding: utf-8 -*-
"""Build a lattice from a full-pinyin string and run ConvertBySysDict on it."""

import sys
import time

import frida


TEXT = sys.argv[1] if len(sys.argv) > 1 else "nihao"

JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const text = %TEXT%;

const getDict = new NativeFunction(base.add(0xECC250), 'pointer', []);
const inputState = new NativeFunction(base.add(0xF9A2A0), 'pointer', [])();
const create = new NativeFunction(base.add(0xE759D0), 'bool',
    ['pointer', 'pointer', 'pointer', 'uint8', 'uint16', 'uint8', 'uint8']);
const convert = new NativeFunction(base.add(0xEF7490), 'void',
    ['pointer', 'pointer', 'pointer', 'pointer', 'uint8', 'pointer', 'pointer']);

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

// Find the engine object: the singleton used by the real conversion.
const findEngine = new NativeFunction(base.add(0xECC250), 'pointer', []);
const candidates = [];

const latA = makeLattice();
const latB = makeLattice();

// engine is passed in by the caller; try the known live pointer if valid.
const engine = ptr(%ENGINE%);
const cand = Memory.alloc(0x40);
Memory.writeByteArray(cand, new Array(0x40).fill(0));
const out = Memory.alloc(0x10);
Memory.writeByteArray(out, new Array(0x10).fill(0));
const kb = Memory.alloc(4);
Memory.writeS32(kb, 256);

let error = null;
try {
    convert(engine, kb, latA.lat, latB.lat, 0, cand, out);
} catch (e) { error = String(e); }

function count(p) {
    try {
        const b = p.add(8).readPointer();
        const e = p.add(0x10).readPointer();
        return e.sub(b).toInt32() / 8;
    } catch (err) { return null; }
}
send({
    type: 'result',
    text,
    aOk: latA.ok,
    bOk: latB.ok,
    count: count(cand),
    outValue: (() => { try { return Memory.readU32(out); } catch (e) { return null; } })(),
    error,
    latAHead: (() => {
        try {
            return Array.from(new Uint8Array(Memory.readByteArray(latA.lat, 0x40)))
                .map(x => x.toString(16).padStart(2, '0')).join(' ');
        } catch (e) { return null; }
    })(),
});
"""


def main():
    engine = sys.argv[2] if len(sys.argv) > 2 else "0x247652d5100"
    procs = [p for p in frida.get_local_device().enumerate_processes()
             if p.name.lower() == 'imeservice.exe']
    if not procs:
        raise SystemExit('ImeService not running')
    session = frida.get_local_device().attach(procs[0].pid)
    script = session.create_script(
        JS.replace("%TEXT%", repr(TEXT)).replace("%ENGINE%", engine)
    )
    script.on("message", lambda m, d: print(m.get("payload", m)))
    script.load()
    time.sleep(2)
    session.detach()


if __name__ == "__main__":
    main()
