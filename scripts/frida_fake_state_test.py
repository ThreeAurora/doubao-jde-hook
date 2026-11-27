# -*- coding: utf-8 -*-
"""Replace the engine's input-state string with full pinyin at the conversion call."""

import time

import frida


JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const getState = base.add(0xF9A2A0);
const conversionCaller = base.add(0xF13883);
let replaced = 0;

function makeFake(real) {
    const fake = Memory.alloc(0x100);
    Memory.copy(fake, real, 0x80);
    const text = 'shishi';
    Memory.writeByteArray(fake, new Array(0x10).fill(0));
    Memory.writeUtf8String(fake, text);
    Memory.writeU64(fake.add(0x10), text.length);
    Memory.writeU64(fake.add(0x18), 15);
    try { Memory.writeU16(fake.add(0x4a), 256); } catch (e) {}
    return fake;
}

Interceptor.attach(getState, {
    onEnter(args) {
        this.caller = this.returnAddress;
    },
    onLeave(retval) {
        if (!this.caller.equals(conversionCaller)) return;
        try {
            const fake = makeFake(retval);
            retval.replace(fake);
            replaced++;
            send({type: 'replaced', count: replaced, real: retval.toString(), fake: fake.toString()});
        } catch (e) {
            send({type: 'error', error: String(e)});
        }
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
    print('[fake-state] attached', flush=True)
    time.sleep(15)
    session.detach()


if __name__ == '__main__':
    main()
