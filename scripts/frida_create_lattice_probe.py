# -*- coding: utf-8 -*-
"""Observe SyllableLattice::CreateLattice arguments during real input."""

import sys
import time

import frida


JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const target = base.add(0xE759D0);
let calls = 0;

function readStdString(p) {
    try {
        const size = Memory.readU64(p.add(0x10)).toNumber();
        const cap = Memory.readU64(p.add(0x18)).toNumber();
        if (size > 256) return null;
        const data = cap >= 16 ? Memory.readPointer(p) : p;
        return Memory.readUtf8String(data, size);
    } catch (e) { return null; }
}

Interceptor.attach(target, {
    onEnter(args) {
        calls++;
        if (calls > 30) return;
        const ret = this.returnAddress;
        send({
            type: 'CreateLattice.enter',
            n: calls,
            caller: ret.toString(),
            this: this.context.rcx.toString(),
            stringPtr: this.context.rdx.toString(),
            text: readStdString(this.context.rdx),
            dict: this.context.r8.toString(),
            r9: this.context.r9.toInt32(),
            s28: Memory.readU64(this.context.rsp.add(0x28)).toString(),
            s30: Memory.readU64(this.context.rsp.add(0x30)).toString(),
            s38: Memory.readU64(this.context.rsp.add(0x38)).toString(),
        });
    },
    onLeave(retval) {
        if (calls <= 30) {
            send({type: 'CreateLattice.leave', n: calls, ret: retval.toInt32()});
        }
    }
});
send({type: 'ready', target: target.toString()});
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
    print(f"[lattice] attached pid={pid}, running {seconds:.0f}s")
    time.sleep(seconds)
    session.detach()
    print("[lattice] detached")


if __name__ == "__main__":
    main()
