# -*- coding: utf-8 -*-
"""Capture the real engine/candidate pointers used by ConvertBySysDict."""

import time

import frida


JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const target = base.add(0xEF7490);
let seen = 0;
Interceptor.attach(target, {
    onEnter(args) {
        if (seen++ > 0) return;
        const engine = this.context.rcx;
        const kbPtr = this.context.rdx;
        let kb = null;
        try { kb = kbPtr.readS32(); } catch (e) {}
        const cand = Memory.readPointer(this.context.rsp.add(0x30));
        const out = Memory.readPointer(this.context.rsp.add(0x38));
        let diff = null;
        try { diff = cand.sub(engine).toString(); } catch (e) {}
        const hits = [];
        for (let off = 0; off < 0x4000; off += 4) {
            try {
                const v = engine.add(off).readS32();
                if (v === 258 || v === 256 || v === 2 || v === 1) {
                    hits.push({off, v});
                }
            } catch (e) { break; }
        }
        send({type: 'capture', engine: engine.toString(), kb,
              cand: cand.toString(), out: out.toString(), diff, hits: hits.slice(0, 40)});
    }
});
send({type: 'ready'});
"""


def main():
    procs = [p for p in frida.get_local_device().enumerate_processes()
             if p.name.lower() == "imeservice.exe"]
    if not procs:
        raise SystemExit("no imeservice")
    session = frida.get_local_device().attach(procs[0].pid)
    script = session.create_script(JS)
    script.on("message", lambda m, d: print(m.get("payload", m), flush=True))
    script.load()
    print("READY", flush=True)
    time.sleep(8)
    session.detach()


if __name__ == "__main__":
    main()
