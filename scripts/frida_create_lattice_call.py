# -*- coding: utf-8 -*-
"""Call SyllableLattice::CreateLattice with a constructed std::string."""

import sys
import time

import frida


TEXT = sys.argv[1] if len(sys.argv) > 1 else "nihao"

JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const getter = new NativeFunction(base.add(0xECC250), 'pointer', []);
const dict = getter();
const create = new NativeFunction(base.add(0xE759D0), 'bool',
    ['pointer', 'pointer', 'pointer', 'uint8', 'uint16', 'uint8', 'uint8']);

const text = %TEXT%;
const bytes = [];
for (let i = 0; i < text.length; i++) bytes.push(text.charCodeAt(i) & 0xff);
const str = Memory.alloc(0x20);
Memory.writeByteArray(str, new Array(0x20).fill(0));
Memory.writeByteArray(str, bytes);
Memory.writeU64(str.add(0x10), bytes.length);
Memory.writeU64(str.add(0x18), 15);

const lattice = Memory.alloc(0x200);
Memory.writeByteArray(lattice, new Array(0x200).fill(0));
let result = false;
let error = null;
try {
    result = create(lattice, str, dict, 0, 0, 1, 0);
} catch (e) {
    error = String(e);
}
const dump = Memory.readByteArray(lattice, 0x100);
send({
    type: 'create',
    text: text,
    dict: dict.toString(),
    result: result,
    error: error,
    bytes: Array.from(new Uint8Array(dump)).map(x => x.toString(16).padStart(2, '0')).join(' '),
});
"""


def main():
    procs = [p for p in frida.get_local_device().enumerate_processes()
             if p.name.lower() == 'imeservice.exe']
    if not procs:
        raise SystemExit('ImeService not running')
    session = frida.get_local_device().attach(procs[0].pid)
    script = session.create_script(JS.replace("%TEXT%", repr(TEXT)))
    script.on("message", lambda m, d: print(m.get("payload", m)))
    script.load()
    time.sleep(1)
    session.detach()


if __name__ == "__main__":
    main()
