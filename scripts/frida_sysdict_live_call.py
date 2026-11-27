# -*- coding: utf-8 -*-
"""Call ConvertBySysDict with the engine's real CandidateUnique container."""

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
const expected = base.add(0x18B0DC8).toString();
if (engine.readPointer().toString() !== expected) {
    send({type: 'engine-mismatch', actual: engine.readPointer().toString(), expected});
} else {
    const getDict = new NativeFunction(base.add(0xECC250), 'pointer', []);
    const create = new NativeFunction(base.add(0xE759D0), 'bool',
        ['pointer', 'pointer', 'pointer', 'uint8', 'uint16', 'uint8', 'uint8']);
    const convert = new NativeFunction(base.add(0xEF7490), 'void',
        ['pointer', 'pointer', 'pointer', 'pointer', 'uint8', 'pointer', 'pointer']);
    const count = new NativeFunction(base.add(0x1053FC0), 'uint64', ['pointer']);
    const dict = getDict();

    function makeLattice(text) {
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

    const a = makeLattice(%TEXT%);
    const b = makeLattice(%TEXT%);
    const kb = Memory.alloc(4);
    Memory.writeS32(kb, %KEYBOARD%);
    const cand = engine.add(0x1820);
    const before = count(cand);
    const out = Memory.alloc(0x10);
    Memory.writeByteArray(out, new Array(0x10).fill(0));
    let error = null;
    try {
        convert(engine, kb, a.lat, b.lat, 0, cand, out);
    } catch (e) {
        error = String(e);
    }
    const after = count(cand);
    const result = {type: 'live-call', text: %TEXT%, kb: %KEYBOARD%,
                    aOk: a.ok, bOk: b.ok, before, after, error};
    try {
        const begin = cand.add(8).readPointer();
        result.items = [];
        for (let i = 0; i < Math.min(Number(after), 8); i++) {
            const p = begin.add(i * 8).readPointer();
            let texts = [];
            for (let off = 0; off < 0x80; off += 8) {
                try {
                    const q = p.add(off).readPointer();
                    if (q.compare(ptr('0x10000')) > 0) {
                        const s = Memory.readUtf16String(q, 24);
                        if (s && s.length) texts.push(s);
                    }
                } catch (e) {}
            }
            result.items.push({p: p.toString(), texts});
        }
    } catch (e) {
        result.readError = String(e);
    }
    send(result);
}
"""


def main():
    procs = [p for p in frida.get_local_device().enumerate_processes()
             if p.name.lower() == 'imeservice.exe']
    if not procs:
        raise SystemExit('ImeService not running')
    session = frida.get_local_device().attach(procs[0].pid)
    script = session.create_script(
        JS.replace("%TEXT%", repr(TEXT))
          .replace("%ENGINE%", hex(ENGINE))
          .replace("%KEYBOARD%", str(KEYBOARD))
    )
    script.on("message", lambda m, d: print(m.get("payload", m)))
    script.load()
    time.sleep(2)
    session.detach()


if __name__ == "__main__":
    main()
