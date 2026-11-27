# -*- coding: utf-8 -*-
"""Call ConvertBySysDict on a copy of the engine's CandidateUnique."""

import time

import frida


ENGINE = 0x2634C646790

JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const engine = ptr(%ENGINE%);
const shared = engine.add(0x1820);

function makeString(text) {
    const s = Memory.alloc(0x20);
    Memory.writeByteArray(s, new Array(0x20).fill(0));
    Memory.writeUtf8String(s, text);
    Memory.writeU64(s.add(0x10), text.length);
    Memory.writeU64(s.add(0x18), 15);
    return s;
}

function copyContainer() {
    const begin = shared.add(0).readPointer();
    const end = shared.add(8).readPointer();
    const count = end.sub(begin).toInt32() / 8;
    const cap = Math.max(count + 64, 0x800);
    const vec = Memory.alloc(cap * 8);
    Memory.copy(vec, begin, count * 8);
    const cand = Memory.alloc(0x40);
    Memory.writeByteArray(cand, new Array(0x40).fill(0));
    Memory.writePointer(cand.add(0), vec);
    Memory.writePointer(cand.add(8), vec.add(count * 8));
    Memory.writePointer(cand.add(0x18), vec.add(cap * 8));
    Memory.writeU64(cand.add(0x10), shared.add(0x10).readU64());
    return {cand, vec, cap, count};
}

function candidateText(p) {
    try {
        const textLen = p.add(0x248).readU32();
        const textPtr = p.add(0x198).readPointer();
        if (textPtr && textLen > 0 && textLen < 128) {
            return Memory.readUtf16String(textPtr, textLen);
        }
    } catch (e) {}
    return null;
}

function dump(cand, before) {
    const begin = cand.add(0).readPointer();
    const end = cand.add(8).readPointer();
    const count = end.sub(begin).toInt32() / 8;
    const items = [];
    for (let i = Math.max(0, before); i < Math.min(count, before + 12); i++) {
        try {
            const p = begin.add(i * 8).readPointer();
            items.push({i, p: p.toString(), text: candidateText(p)});
        } catch (e) {}
    }
    return {count, items};
}

if (!engine.readPointer().equals(base.add(0x18B0DC8))) {
    send({type: 'bad-engine'});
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
    ]) {
        const str = makeString(trial.text);
        const latA = Memory.alloc(0x200);
        const latB = Memory.alloc(0x200);
        Memory.writeByteArray(latA, new Array(0x200).fill(0));
        Memory.writeByteArray(latB, new Array(0x200).fill(0));
        const buildOk = build(latA, str, dict, engine.add(8), trial.kb, 1);
        if (buildOk) build(latB, str, dict, engine.add(8), trial.kb, 1);

        const copy = copyContainer();
        const kb = Memory.alloc(4);
        Memory.writeS32(kb, trial.kb);
        const out = Memory.alloc(0x10);
        Memory.writeByteArray(out, new Array(0x10).fill(0));
        let error = null;
        try { convert(engine, kb, latA, latB, 0, copy.cand, out); } catch (e) { error = String(e); }
        results.push({trial, buildOk, error, before: copy.count,
                      after: dump(copy.cand, copy.count)});
    }
    send({type: 'copy-container', results});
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
