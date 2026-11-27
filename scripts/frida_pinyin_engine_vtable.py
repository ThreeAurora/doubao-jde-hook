# -*- coding: utf-8 -*-
"""Log which oime_engine::pinyin::Engine vtable methods run during real input."""

import sys
import time

import frida


VTABLE_RVA = 0x18B0DC8
JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const vt = base.add(0x18B0DC8);
const textStart = 0x1000;
const textEnd = 0x15c5f84;
const counts = {};
let hooked = 0;

for (let i = 0; i < 96; i++) {
    let p;
    try { p = vt.add(i * 8).readPointer(); } catch (e) { continue; }
    if (p.compare(base) < 0) continue;
    const rva = p.sub(base).toUInt32();
    if (rva < textStart || rva >= textEnd) continue;
    counts[i] = 0;
    hooked++;
    try {
        Interceptor.attach(p, {
            onEnter(args) {
                counts[i]++;
                if (counts[i] <= 2) {
                    send({
                        type: 'hit',
                        index: i,
                        rva: rva,
                        this: this.context.rcx.toString(),
                        a1: this.context.rdx.toString(),
                        a2: this.context.r8.toString(),
                        a3: this.context.r9.toString(),
                    });
                }
            }
        });
    } catch (e) {
        send({type: 'attach-error', index: i, rva: rva, error: String(e)});
    }
}
send({type: 'ready', base: base.toString(), vtable: vt.toString(), hooked: hooked});

let tick = 0;
setInterval(() => {
    tick++;
    if (tick % 2 === 0) {
        send({type: 'counts', counts: counts});
    }
}, 1000);
"""


def on_message(message, data):
    if message.get("type") == "error":
        print("[JS ERROR]", message.get("description"))
    else:
        print(message.get("payload", message))


def main():
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 30.0
    procs = [p for p in frida.get_local_device().enumerate_processes()
             if p.name.lower() == 'imeservice.exe']
    if not procs:
        raise SystemExit('ImeService not running')
    pid = procs[0].pid
    session = frida.get_local_device().attach(pid)
    script = session.create_script(JS)
    script.on("message", on_message)
    script.load()
    print(f"[vtable] attached pid={pid}, running {seconds:.0f}s")
    time.sleep(seconds)
    session.detach()
    print("[vtable] detached")


if __name__ == "__main__":
    main()
