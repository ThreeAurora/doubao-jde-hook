# -*- coding: utf-8 -*-
"""Compare candidate counts: 小鹤 keys vs full-pinyin spelling.

Uses the engine's real CandidateUnique (engine+0x1820, count at +0x10) and
restores the container header after each trial so engine state stays clean.
"""

import sys
import time

import frida


JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const target = base.add(0xEF7490);
const convert = new NativeFunction(target, 'void',
    ['pointer', 'pointer', 'pointer', 'pointer', 'uint8', 'pointer', 'pointer']);
const getDict = new NativeFunction(base.add(0xECC250), 'pointer', []);
const create = new NativeFunction(base.add(0xE759D0), 'bool',
    ['pointer', 'pointer', 'pointer', 'uint8', 'uint16', 'uint8', 'uint8']);
let done = false;

function makeLattice(text, dict) {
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

Interceptor.attach(target, {
    onEnter(args) {
        if (done) return;
        done = true;
        const engine = this.context.rcx;
        const dict = getDict();
        const cand = engine.add(0x1820);
        const results = [];

        for (const trial of [
            {text: 'uiui',     kb: 0,   note: '小鹤键 uiui'},
            {text: 'shishi',   kb: 256, note: '全拼 shishi'},
            {text: 'uiuizi',   kb: 0,   note: '小鹤键 uiuizi'},
            {text: 'shishizi', kb: 256, note: '全拼 shishizi'},
            {text: 'vuum',     kb: 0,   note: '小鹤简拼 vuum'},
            {text: "sh'u'sh'm'", kb: 256, note: '简拼展开'},
        ]) {
            const header = Memory.readByteArray(cand, 0x40);
            const saved = Array.from(new Uint8Array(header));
            const a = makeLattice(trial.text, dict);
            const b = makeLattice(trial.text, dict);
            const kb = Memory.alloc(4);
            Memory.writeS32(kb, trial.kb);
            const out = Memory.alloc(0x10);
            Memory.writeByteArray(out, new Array(0x10).fill(0));
            let error = null;
            try {
                convert(engine, kb, a.lat, b.lat, 0, cand, out);
            } catch (e) { error = String(e); }
            let count = null;
            try { count = cand.add(0x10).readS32(); } catch (e) {}
            let count64 = null;
            try { count64 = cand.add(0x10).readPointer().toString(); } catch (e) {}
            results.push({text: trial.text, kb: trial.kb, note: trial.note,
                          latticeOk: a.ok, count, count64,
                          outValue: (() => { try { return out.readU32(); } catch (e) { return null; } })(),
                          error});
            Memory.writeByteArray(cand, saved);
        }
        send({type: 'compare2', results});
    }
});
send({type: 'ready'});
"""


def main():
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 60.0
    procs = [p for p in frida.get_local_device().enumerate_processes()
             if p.name.lower() == 'imeservice.exe']
    if not procs:
        raise SystemExit('ImeService not running')
    session = frida.get_local_device().attach(procs[0].pid)
    script = session.create_script(JS)
    script.on("message", lambda m, d: print(m.get("payload", m)))
    script.load()
    print(f"[compare2] attached pid={procs[0].pid}, waiting for one keystroke")
    time.sleep(seconds)
    session.detach()
    print("[compare2] detached")


if __name__ == "__main__":
    main()
