# -*- coding: utf-8 -*-
"""Call the real pinyin ConvertBySysDict (0x140ef7490) with a lattice."""

import sys
import time

import frida


TEXT = sys.argv[1] if len(sys.argv) > 1 else "nihao"
ENGINE = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0x247652D5100
KEYBOARD = int(sys.argv[3]) if len(sys.argv) > 3 else 256

JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const engine = ptr(%ENGINE%);
const expectedVtable = base.add(0x18B0DC8);
const actualVtable = engine.readPointer().toString();
if (actualVtable !== expectedVtable.toString()) {
    send({type: 'engine-mismatch', engine: engine.toString(),
          actual: actualVtable, expected: expectedVtable.toString()});
} else {
    const inputState = new NativeFunction(base.add(0xF9A2A0), 'pointer', [])();
    const flag42 = Memory.readU8(inputState.add(0x42));
    const flag4a = Memory.readU16(inputState.add(0x4a));
    const flag4c = Memory.readU8(inputState.add(0x4c));
    const getter = new NativeFunction(base.add(0xECC250), 'pointer', [])();
    const create = new NativeFunction(base.add(0xE759D0), 'bool',
        ['pointer', 'pointer', 'pointer', 'uint8', 'uint16', 'uint8', 'uint8']);
    const convert = new NativeFunction(base.add(0xEF7490), 'void',
        ['pointer', 'pointer', 'pointer', 'pointer', 'uint8', 'pointer', 'pointer']);

    const text = %TEXT%;
    const str = Memory.alloc(0x20);
    Memory.writeByteArray(str, new Array(0x20).fill(0));
    Memory.writeUtf8String(str, text);
    Memory.writeU64(str.add(0x10), text.length);
    Memory.writeU64(str.add(0x18), 15);

    const lattice = Memory.alloc(0x200);
    Memory.writeByteArray(lattice, new Array(0x200).fill(0));
    const latticeOk = create(lattice, str, getter, flag42 ? flag4c : 0, flag4a, 1, 0);

    const kb = Memory.alloc(4);
    Memory.writeS32(kb, %KEYBOARD%);
    const candidates = Memory.alloc(0x40);
    Memory.writeByteArray(candidates, new Array(0x40).fill(0));
    const out = Memory.alloc(0x10);
    Memory.writeByteArray(out, new Array(0x10).fill(0));

    let error = null;
    try {
        convert(engine, kb, lattice, lattice, 0, candidates, out);
    } catch (e) {
        error = String(e);
    }

    let count = null;
    let ptrs = [];
    let dumps = [];
    let strings = [];
    try {
        const begin = candidates.add(8).readPointer();
        const end = candidates.add(0x10).readPointer();
        count = end.sub(begin).toInt32() / 8;
        for (let i = 0; i < Math.min(count, 10); i++) {
            const p = begin.add(i * 8).readPointer();
            ptrs.push(p.toString());
            const raw = Memory.readByteArray(p, 0x80);
            dumps.push(Array.from(new Uint8Array(raw))
                .map(x => x.toString(16).padStart(2, '0')).join(' '));
            let found = [];
            for (let off = 0; off < 0x80; off += 8) {
                try {
                    const q = p.add(off).readPointer();
                    if (q.compare(ptr('0x10000')) > 0) {
                        const s = Memory.readUtf16String(q, 32);
                        if (s && s.length > 0) found.push(s);
                    }
                } catch (e) {}
            }
            strings.push(found);
        }
    } catch (e) {
        error = (error || '') + ' read=' + String(e);
    }
    send({
        type: 'sysdict-call',
        text: text,
        keyboardByte: %KEYBOARD%,
        flag42: flag42,
        flag4a: flag4a,
        flag4c: flag4c,
        latticeOk: latticeOk,
        error: error,
        count: count,
        ptrs: ptrs,
        dumps: dumps,
        strings: strings,
        out0: out.readU32(),
    });
}
"""


def main():
    procs = [p for p in frida.get_local_device().enumerate_processes()
             if p.name.lower() == 'imeservice.exe']
    if not procs:
        raise SystemExit('ImeService not running')
    session = frida.get_local_device().attach(procs[0].pid)
    script = session.create_script(
        JS.replace("%TEXT%", repr(TEXT)).replace("%ENGINE%", hex(ENGINE))
          .replace("%KEYBOARD%", str(KEYBOARD))
    )
    script.on("message", lambda m, d: print(m.get("payload", m)))
    script.load()
    time.sleep(2)
    session.detach()


if __name__ == "__main__":
    main()
