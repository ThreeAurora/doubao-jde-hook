# -*- coding: utf-8 -*-
"""Dump stack argument slots and engine+0x1820 at a real ConvertBySysDict call."""

import sys
import time

import frida


JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const target = base.add(0xEF7490);
let n = 0;

function hex(p, size) {
    try {
        const raw = Memory.readByteArray(p, size);
        return Array.from(new Uint8Array(raw))
            .map(x => x.toString(16).padStart(2, '0')).join(' ');
    } catch (e) { return 'ERR ' + e; }
}

function q(p) {
    try { return p.readPointer().toString(); } catch (e) { return 'ERR'; }
}

Interceptor.attach(target, {
    onEnter(args) {
        this.n = ++n;
        if (this.n > 4) return;
        const sp = this.context.rsp;
        this.engine = this.context.rcx;
        const slots = {};
        for (let off = 0x20; off <= 0x48; off += 8) {
            slots['rsp+' + off.toString(16)] = q(sp.add(off));
        }
        const base1820 = this.engine.add(0x1820);
        send({
            type: 'slots',
            n: this.n,
            engine: this.engine.toString(),
            slots,
            engine1820: hex(base1820, 0x30),
            engine1820_ptrs: [q(base1820), q(base1820.add(8)), q(base1820.add(0x10))],
            kb: (() => { try { return Memory.readS32(this.context.rdx); } catch (e) { return null; } })(),
        });
    }
});
send({type: 'ready'});
"""


def main():
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 45.0
    procs = [p for p in frida.get_local_device().enumerate_processes()
             if p.name.lower() == 'imeservice.exe']
    if not procs:
        raise SystemExit('ImeService not running')
    session = frida.get_local_device().attach(procs[0].pid)
    script = session.create_script(JS)
    script.on("message", lambda m, d: print(m.get("payload", m)))
    script.load()
    print(f"[slots] attached pid={procs[0].pid}")
    time.sleep(seconds)
    session.detach()
    print("[slots] detached")


if __name__ == "__main__":
    main()
