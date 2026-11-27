# -*- coding: utf-8 -*-
"""Observe the suspected pinyin Engine::ConvertBySysDict call."""

import sys
import time

import frida


JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const target = base.add(0xF0D150);
let n = 0;

function i32(p) {
    try { return Memory.readS32(p); } catch (e) { return null; }
}

Interceptor.attach(target, {
    onEnter(args) {
        n++;
        if (n > 20) return;
        send({
            type: 'convert.enter',
            n: n,
            caller: this.returnAddress.toString(),
            this: this.context.rcx.toString(),
            arg1: this.context.rdx.toString(),
            arg1_value: i32(this.context.rdx),
            arg2: this.context.r8.toString(),
            arg3: this.context.r9.toString(),
            s28: Memory.readU64(this.context.rsp.add(0x28)).toString(),
            s30: Memory.readU64(this.context.rsp.add(0x30)).toString(),
            s38: Memory.readU64(this.context.rsp.add(0x38)).toString(),
        });
    },
    onLeave(retval) {
        if (n <= 20) send({type: 'convert.leave', n: n, ret: retval.toString()});
    }
});
send({type: 'ready', target: target.toString()});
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
    print(f"[convert] attached pid={procs[0].pid}, running {seconds:.0f}s")
    time.sleep(seconds)
    session.detach()
    print("[convert] detached")


if __name__ == "__main__":
    main()
