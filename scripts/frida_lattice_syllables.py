# -*- coding: utf-8 -*-
"""Build lattices from several strings and dump the syllable ids doubao produced."""

import sys
import time

import frida


TEXTS = sys.argv[1:] or ["shishizi", "sh'sh'z'", "shshz", "uiuizi", "shi'shi'zi'"]

JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const getDict = new NativeFunction(base.add(0xECC250), 'pointer', []);
const create = new NativeFunction(base.add(0xE759D0), 'bool',
    ['pointer', 'pointer', 'pointer', 'uint8', 'uint16', 'uint8', 'uint8']);
const dict = getDict();
const texts = %TEXTS%;
const results = [];

for (const text of texts) {
    const str = Memory.alloc(0x20);
    Memory.writeByteArray(str, new Array(0x20).fill(0));
    Memory.writeUtf8String(str, text);
    Memory.writeU64(str.add(0x10), text.length);
    Memory.writeU64(str.add(0x18), 15);
    const lat = Memory.alloc(0x200);
    Memory.writeByteArray(lat, new Array(0x200).fill(0));
    const ok = create(lat, str, dict, 0, 0, 1, 0);
    const raw = Array.from(new Uint8Array(Memory.readByteArray(lat, 0x60)))
        .map(x => x.toString(16).padStart(2, '0')).join(' ');
    const begin = (() => { try { return lat.readPointer(); } catch (e) { return null; } })();
    const end = (() => { try { return lat.add(8).readPointer(); } catch (e) { return null; } })();
    const entry = {text, ok, raw, count: null, ids: []};
    try {
        entry.count = end.sub(begin).toInt32() / 2;
        for (let i = 0; i < Math.min(entry.count, 24); i++) {
            entry.ids.push(begin.add(i * 2).readU16());
        }
    } catch (e) { entry.error = String(e); }
    results.push(entry);
}
send({type: 'syllables', results});
"""


def main():
    procs = [p for p in frida.get_local_device().enumerate_processes()
             if p.name.lower() == 'imeservice.exe']
    if not procs:
        raise SystemExit('ImeService not running')
    session = frida.get_local_device().attach(procs[0].pid)
    script = session.create_script(JS.replace("%TEXTS%", repr(TEXTS)))
    script.on("message", lambda m, d: print(m.get("payload", m)))
    script.load()
    time.sleep(2)
    session.detach()


if __name__ == "__main__":
    main()
