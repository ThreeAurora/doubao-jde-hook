# -*- coding: utf-8 -*-
"""Read candidate objects from engine+0x1820 after a real ConvertBySysDict call."""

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

function plausible(p) {
    try {
        if (p.isNull()) return false;
        const v = p.toUInt32();
        return v > 0x10000;
    } catch (e) { return false; }
}

Interceptor.attach(target, {
    onEnter(args) {
        this.n = ++n;
        this.engine = this.context.rcx;
    },
    onLeave(retval) {
        if (this.n > 3) return;
        const cand = this.engine.add(0x1820);
        const begin = cand.add(8).readPointer();
        const end = cand.add(0x10).readPointer();
        const delta = end.sub(begin).toInt32();
        const out = {
            type: 'cand',
            n: this.n,
            engine: this.engine.toString(),
            begin: begin.toString(),
            end: end.toString(),
            delta,
            head: hex(cand, 0x20),
            items: [],
        };
        const count = Math.max(0, Math.min(delta / 8, 12));
        for (let i = 0; i < count; i++) {
            let p = null;
            try { p = begin.add(i * 8).readPointer(); } catch (e) { continue; }
            if (!plausible(p)) continue;
            const item = {i, ptr: p.toString(), raw: hex(p, 0x40), texts: []};
            for (let off = 0; off < 0x40; off += 8) {
                try {
                    const s = p.add(off).readPointer();
                    if (plausible(s)) {
                        const t = Memory.readUtf16String(s, 16);
                        if (t && t.length > 0 && /[\u4e00-\u9fff]/.test(t)) {
                            item.texts.push({off: '0x' + off.toString(16), t});
                        }
                    }
                } catch (e) {}
            }
            out.items.push(item);
        }
        send(out);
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
    print(f"[cand] attached pid={procs[0].pid}")
    time.sleep(seconds)
    session.detach()
    print("[cand] detached")


if __name__ == "__main__":
    main()
