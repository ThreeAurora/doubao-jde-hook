# -*- coding: utf-8 -*-
"""Capture native make_phrase arguments (consumed length + syllables)."""

import time

import frida


JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const target = base.add(0xE67420);
let n = 0;

function u16s(ptrBegin, ptrEnd) {
    try {
        const count = ptrEnd.sub(ptrBegin).toInt32() / 2;
        if (count < 0 || count > 32) return null;
        const out = [];
        for (let i = 0; i < count; i++) {
            out.push(ptrBegin.add(i * 2).readU16());
        }
        return {count, values: out};
    } catch (e) { return null; }
}

Interceptor.attach(target, {
    onEnter(args) {
        if (n++ > 60) return;
        const phrase = this.context.rcx;
        const syllables = this.context.rdx;
        const consumed = this.context.r8.toInt32() & 0xffff;
        const raw = this.context.r9;
        let text = null;
        try {
            const len = phrase.add(0x10).readU64().toNumber();
            const ptr = phrase.add(0x18).readU64().toNumber() < 8
                ? phrase : phrase.add(0).readPointer();
            if (len > 0 && len < 32) text = Memory.readUtf16String(ptr, len);
        } catch (e) {}
        let rawStr = null;
        try {
            const len = raw.add(0x10).readU64().toNumber();
            if (len > 0 && len < 64) rawStr = Memory.readUtf8String(raw.add(0), len);
        } catch (e) {}
        const syl = u16s(syllables.add(0).readPointer(), syllables.add(8).readPointer());
        send({type: 'mp', n, text, consumed, raw: rawStr, syl});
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
    print('[mp] attached', flush=True)
    time.sleep(20)
    session.detach()


if __name__ == '__main__':
    main()
