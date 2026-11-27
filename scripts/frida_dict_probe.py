# -*- coding: utf-8 -*-
"""Call the pinyin dictionary/engine getter and inspect the returned object."""

import time

import frida


JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const getter = new NativeFunction(base.add(0xECC250), 'pointer', []);
const value = getter();
const out = {
    type: 'dict',
    value: value.toString(),
    q: [],
    vtable: null,
    bytes: null,
};
try {
    for (let i = 0; i < 16; i++) out.q.push(value.add(i * 8).readPointer().toString());
    const vt = value.readPointer();
    out.vtable = vt.toString();
    const buf = Memory.readByteArray(value, 128);
    out.bytes = Array.from(new Uint8Array(buf)).map(x => x.toString(16).padStart(2, '0')).join(' ');
} catch (e) {
    out.error = String(e);
}
send(out);
"""


def main():
    procs = [p for p in frida.get_local_device().enumerate_processes()
             if p.name.lower() == 'imeservice.exe']
    if not procs:
        raise SystemExit('ImeService not running')
    session = frida.get_local_device().attach(procs[0].pid)
    script = session.create_script(JS)
    script.on("message", lambda m, d: print(m.get("payload", m)))
    script.load()
    time.sleep(1)
    session.detach()


if __name__ == "__main__":
    main()
