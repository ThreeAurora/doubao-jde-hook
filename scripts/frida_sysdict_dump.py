# -*- coding: utf-8 -*-
"""Dump the CandidateUnique produced by the real pinyin ConvertBySysDict."""

import sys
import time

import frida


JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const target = base.add(0xEF7490);
let n = 0;

function hexDump(p, size) {
    try {
        const raw = Memory.readByteArray(p, size);
        return Array.from(new Uint8Array(raw))
            .map(x => x.toString(16).padStart(2, '0')).join(' ');
    } catch (e) { return null; }
}

Interceptor.attach(target, {
    onEnter(args) {
        this.n = ++n;
        this.kb = this.context.rdx;
        this.latA = this.context.r8;
        this.latB = this.context.r9;
        this.candRef = Memory.readPointer(this.context.rsp.add(0x28));
        this.outRef = Memory.readPointer(this.context.rsp.add(0x30));
        this.flag = Memory.readU8(this.context.rsp.add(0x20));
    },
    onLeave(retval) {
        if (this.n > 12) return;
        const result = {
            type: 'sysdict',
            n: this.n,
            kb: (() => { try { return Memory.readS32(this.kb); } catch (e) { return null; } })(),
            flag: this.flag,
            candRef: this.candRef.toString(),
            outRef: this.outRef.toString(),
            latA: hexDump(this.latA, 0x40),
            latB: hexDump(this.latB, 0x40),
            candHead: hexDump(this.candRef, 0x20),
            outHead: hexDump(this.outRef, 0x10),
        };
        try {
            const begin = this.candRef.add(8).readPointer();
            const end = this.candRef.add(0x10).readPointer();
            result.count = end.sub(begin).toInt32() / 8;
            result.items = [];
            for (let i = 0; i < Math.min(result.count, 6); i++) {
                const p = begin.add(i * 8).readPointer();
                result.items.push({p: p.toString(), head: hexDump(p, 0x60)});
            }
        } catch (e) {
            result.error = String(e);
        }
        send(result);
    }
});
send({type: 'ready'});
"""


def main():
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 30.0
    procs = [p for p in frida.get_local_device().enumerate_processes()
             if p.name.lower() == 'imeservice.exe']
    if not procs:
        raise SystemExit('ImeService not running')
    session = frida.get_local_device().attach(procs[0].pid)
    script = session.create_script(JS)
    script.on("message", lambda m, d: print(m.get("payload", m)))
    script.load()
    print(f"[dump] attached pid={procs[0].pid}, running {seconds:.0f}s")
    time.sleep(seconds)
    session.detach()
    print("[dump] detached")


if __name__ == "__main__":
    main()
