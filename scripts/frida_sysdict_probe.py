# -*- coding: utf-8 -*-
"""Observe the real pinyin Engine::ConvertBySysDict (0x140ef7490)."""

import sys
import time

import frida


JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const target = base.add(0xEF7490);
let n = 0;

function u64(p) {
    try { return Memory.readU64(p).toString(); } catch (e) { return null; }
}

Interceptor.attach(target, {
    onEnter(args) {
        n++;
        if (n > 20) return;
        send({
            type: 'sysdict.enter',
            n: n,
            caller: this.returnAddress.toString(),
            this: this.context.rcx.toString(),
            arg1: this.context.rdx.toString(),
            arg1_value: (() => { try { return Memory.readS32(this.context.rdx); } catch (e) { return null; } })(),
            arg2: this.context.r8.toString(),
            arg3: this.context.r9.toString(),
            s28: u64(this.context.rsp.add(0x28)),
            s30: u64(this.context.rsp.add(0x30)),
            s38: u64(this.context.rsp.add(0x38)),
        });
    },
    onLeave(retval) {
        if (n <= 20) send({type: 'sysdict.leave', n: n});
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
    print(f"[sysdict] attached pid={procs[0].pid}, running {seconds:.0f}s")
    time.sleep(seconds)
    session.detach()
    print("[sysdict] detached")


if __name__ == "__main__":
    main()
