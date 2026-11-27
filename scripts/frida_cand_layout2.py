# -*- coding: utf-8 -*-
"""Dump the real CandidateUnique (6th arg at rsp+0x30) before/after conversion."""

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
    } catch (e) { return 'ERR'; }
}

Interceptor.attach(target, {
    onEnter(args) {
        this.n = ++n;
        this.engine = this.context.rcx;
        this.cand = Memory.readPointer(this.context.rsp.add(0x30));
        this.outPtr = Memory.readPointer(this.context.rsp.add(0x38));
        this.before = hex(this.cand, 0x40);
        this.outBefore = (() => { try { return Memory.readU32(this.outPtr); } catch (e) { return null; } })();
    },
    onLeave(retval) {
        if (this.n > 3) return;
        send({
            type: 'cand2',
            n: this.n,
            engine: this.engine.toString(),
            cand: this.cand.toString(),
            before: this.before,
            after: hex(this.cand, 0x40),
            outBefore: this.outBefore,
            outAfter: (() => { try { return Memory.readU32(this.outPtr); } catch (e) { return null; } })(),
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
    print(f"[cand2] attached pid={procs[0].pid}")
    time.sleep(seconds)
    session.detach()
    print("[cand2] detached")


if __name__ == "__main__":
    main()
