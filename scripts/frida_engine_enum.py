# -*- coding: utf-8 -*-
"""Enumerate objects whose first pointer is the pinyin engine vtable."""

import time

import frida


JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const vtable = base.add(0x18B0DC8);
const pattern = (() => {
    let s = vtable.toString().slice(2).padStart(16, '0');
    let out = '';
    for (let i = 14; i >= 0; i -= 2) out += s.substr(i, 2) + ' ';
    return out.trim();
})();

function u64(p) {
    try { return p.toString(); } catch (e) { return null; }
}
function s32(p) {
    try { return p.readS32(); } catch (e) { return null; }
}
function describe(e) {
    const out = {engine: e.toString(), ok: false};
    try {
        out.vt = e.readPointer().toString();
        const c = e.add(0x1820);
        const b = c.add(8).readPointer();
        const en = c.add(0x10).readPointer();
        const cap = c.add(0x18).readPointer();
        out.cand = {begin: b.toString(), end: en.toString(), cap: cap.toString(),
                    count: en.sub(b).toInt32() / 8};
        out.ok = !b.isNull() && !en.isNull() && en.compare(b) >= 0 &&
                 (en.sub(b).toInt32() % 8 === 0) &&
                 (en.sub(b).toInt32() / 8) < 1000000;
        const r = e.add(0x3a0);
        const rb = r.add(8).readPointer();
        const re = r.add(0x10).readPointer();
        out.ranked = {begin: rb.toString(), end: re.toString(),
                      count: re.sub(rb).toInt32() / 8};
        out.v1740 = s32(e.add(0x1740));
        out.v17d0 = s32(e.add(0x17d0));
    } catch (e) {
        out.error = String(e);
    }
    return out;
}

const found = [];
for (const r of Process.enumerateRanges('rw-')) {
    if (r.size > 0x20000000) continue;
    try {
        const matches = Memory.scanSync(r.base, r.size, pattern);
        for (const m of matches) {
            if (found.length >= 40) break;
            const e = m.address;
            if (e.readPointer().equals(vtable)) found.push(describe(e));
        }
    } catch (e) {}
    if (found.length >= 40) break;
}
send({type: 'engines', vtable: vtable.toString(), found});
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
    time.sleep(3)
    session.detach()


if __name__ == '__main__':
    main()
