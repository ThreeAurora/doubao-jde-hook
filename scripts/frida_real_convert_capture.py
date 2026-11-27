# -*- coding: utf-8 -*-
"""Capture the real CandidateUnique argument of ConvertBySysDict."""

import time

import frida


JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const target = base.add(0xEF7490);
let n = 0;

function hex(p, size) {
    try {
        return Array.from(new Uint8Array(Memory.readByteArray(p, size)))
            .map(x => x.toString(16).padStart(2, '0')).join(' ');
    } catch (e) { return 'ERR'; }
}

function dumpVector(p) {
    const out = {ptr: p.toString(), hex: hex(p, 0x40)};
    try {
        const begin = p.add(0).readPointer();
        const end = p.add(8).readPointer();
        out.begin = begin.toString();
        out.end = end.toString();
        out.count = end.sub(begin).toInt32() / 8;
        out.items = [];
        for (let i = 0; i < Math.min(out.count, 8); i++) {
            const item = begin.add(i * 8).readPointer();
            const texts = [];
            for (let off = 0; off < 0x100; off += 8) {
                try {
                    const q = item.add(off).readPointer();
                    if (q.compare(ptr('0x10000')) > 0) {
                        const s = Memory.readUtf16String(q, 64);
                        if (s && s.length && /[\u4e00-\u9fff]/.test(s)) {
                            texts.push({off: '0x' + off.toString(16), s});
                        }
                    }
                } catch (e) {}
            }
            out.items.push({p: item.toString(), texts});
        }
    } catch (e) {
        out.error = String(e);
    }
    return out;
}

Interceptor.attach(target, {
    onEnter(args) {
        if (n++ > 0) return;
        this.caller = this.returnAddress;
        this.engine = this.context.rcx;
        this.kb = (() => { try { return this.context.rdx.readS32(); } catch (e) { return null; } })();
        this.slot28 = Memory.readPointer(this.context.rsp.add(0x28));
        this.slot30 = Memory.readPointer(this.context.rsp.add(0x30));
        this.before28 = hex(this.slot28, 0x40);
        this.before30 = hex(this.slot30, 0x40);
    },
    onLeave(retval) {
        if (n > 1) return;
        send({
            type: 'real-convert',
            caller: this.caller.toString(),
            engine: this.engine.toString(),
            kb: this.kb,
            slot28: dumpVector(this.slot28),
            slot30: {ptr: this.slot30.toString(), hex: hex(this.slot30, 0x40)},
            before28: this.before28,
            before30: this.before30,
            after28: hex(this.slot28, 0x40),
            after30: hex(this.slot30, 0x40),
        });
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
    print('[real-convert] attached', flush=True)
    time.sleep(15)
    session.detach()


if __name__ == '__main__':
    main()
