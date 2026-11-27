# -*- coding: utf-8 -*-
"""Capture a real conversion, then run full-pinyin tests on a candidate copy."""

import time

import frida


JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const target = base.add(0xEF7490);
let done = false;

function makeString(text) {
    const s = Memory.alloc(0x20);
    Memory.writeByteArray(s, new Array(0x20).fill(0));
    Memory.writeUtf8String(s, text);
    Memory.writeU64(s.add(0x10), text.length);
    Memory.writeU64(s.add(0x18), 15);
    return s;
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

function dump(cand, start, limit) {
    const begin = cand.add(0).readPointer();
    const end = cand.add(8).readPointer();
    const count = end.sub(begin).toInt32() / 8;
    const items = [];
    for (let i = start; i < Math.min(count, start + limit); i++) {
        try {
            const p = begin.add(i * 8).readPointer();
            items.push({i, p: p.toString(), text: candidateText(p)});
        } catch (e) {}
    }
    return {count, items};
}

function copyContainer(cand) {
    const begin = cand.add(0).readPointer();
    const end = cand.add(8).readPointer();
    const count = end.sub(begin).toInt32() / 8;
    const cap = Math.max(count + 64, 0x800);
    const vec = Memory.alloc(cap * 8);
    Memory.copy(vec, begin, count * 8);
    const out = Memory.alloc(0x40);
    Memory.writeByteArray(out, new Array(0x40).fill(0));
    Memory.writePointer(out.add(0), vec);
    Memory.writePointer(out.add(8), vec.add(count * 8));
    Memory.writePointer(out.add(0x18), vec.add(cap * 8));
    Memory.writeU64(out.add(0x10), cand.add(0x10).readU64());
    return {cand: out, count};
}

Interceptor.attach(target, {
    onEnter(args) {
        if (done) return;
        done = true;
        this.engine = this.context.rcx;
        this.cand = Memory.readPointer(this.context.rsp.add(0x30));
    },
    onLeave(retval) {
        try {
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
                const buildOk = build(latA, str, dict, this.engine.add(8), trial.kb, 1);
                if (buildOk) build(latB, str, dict, this.engine.add(8), trial.kb, 1);
                const copy = copyContainer(this.cand);
                const kb = Memory.alloc(4);
                Memory.writeS32(kb, trial.kb);
                const out = Memory.alloc(0x10);
                Memory.writeByteArray(out, new Array(0x10).fill(0));
                let error = null;
                try { convert(this.engine, kb, latA, latB, 0, copy.cand, out); }
                catch (e) { error = String(e); }
                results.push({trial, buildOk, error,
                              beforeCount: copy.count,
                              tail: dump(copy.cand, copy.count, 12),
                              head: dump(copy.cand, 0, 4)});
            }
            send({type: 'real-fullpinyin', engine: this.engine.toString(),
                  realCount: (() => {
                      try { return this.cand.add(8).readPointer().sub(this.cand.add(0).readPointer()).toInt32() / 8; }
                      catch (e) { return null; }
                  })(), results});
        } catch (e) {
            send({type: 'error', error: String(e)});
        }
    }
});
send({type: 'ready'});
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
    print('[real-fullpinyin] attached', flush=True)
    time.sleep(15)
    session.detach()


if __name__ == '__main__':
    main()
