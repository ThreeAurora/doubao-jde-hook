# -*- coding: utf-8 -*-
"""Poll the real engine CandidateUnique and dump code/text fields."""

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

function validPtr(p) {
    try { return p.compare(ptr('0x10000')) > 0; } catch (e) { return false; }
}

const innerVtable = base.add(0x18A5190);

function validCandidate(p) {
    try {
        return validPtr(p) && p.compare(ptr('0x7fffffffffff')) < 0 &&
               p.readPointer().equals(innerVtable);
    } catch (e) { return false; }
}

function readWide(p, len) {
    try {
        if (!validPtr(p) || len <= 0 || len > 128) return null;
        return Memory.readUtf16String(p, len);
    } catch (e) { return null; }
}

function readCode(p, len) {
    try {
        if (len <= 0 || len > 64) return null;
        return Memory.readUtf8String(p, len);
    } catch (e) { return null; }
}

function findEngine() {
    for (const r of Process.enumerateRanges('rw-')) {
        if (r.size > 0x20000000) continue;
        try {
            const matches = Memory.scanSync(r.base, r.size, pattern);
            for (const m of matches) {
                const e = m.address;
                if (!e.readPointer().equals(vtable)) continue;
                try {
                    const c = e.add(0x1820);
                    const begin = c.add(0).readPointer();
                    const end = c.add(8).readPointer();
                    if (!validPtr(begin) || !validPtr(end) || end.compare(begin) < 0) continue;
                    const count = end.sub(begin).toInt32() / 8;
                    if (count <= 0 || count >= 2000) continue;
                    const first = begin.readPointer();
                    if (!validCandidate(first)) continue;
                    return {e, c, count};
                } catch (x) {}
            }
        } catch (e) {}
    }
    return null;
}

function dump(c, count) {
    const begin = c.add(0).readPointer();
    const out = [];
    for (let i = 0; i < Math.min(count, 16); i++) {
        let p;
        try { p = begin.add(i * 8).readPointer(); } catch (e) { continue; }
        if (!validCandidate(p)) continue;
        const codeLen = (() => { try { return p.add(0x118).readU32(); } catch (e) { return 0; } })();
        const code = readCode(p.add(0x120), codeLen);
        const textPtr = (() => { try { return p.add(0x198).readPointer(); } catch (e) { return null; } })();
        const textLen = (() => { try { return p.add(0x248).readU32(); } catch (e) { return 0; } })();
        let text = readWide(textPtr, textLen);
        const found = [];
        if (!text) {
            for (let off = 0; off < 0x100; off += 8) {
                try {
                    const q = p.add(off).readPointer();
                    if (validPtr(q)) {
                        const s = Memory.readUtf16String(q, 32);
                        if (s && s.length && /[\u4e00-\u9fff]/.test(s)) {
                            found.push({off: '0x' + off.toString(16), s});
                        }
                    }
                } catch (e) {}
            }
        }
        out.push({i, p: p.toString(), codeLen, code, textLen, text, found});
    }
    return out;
}

send({type: 'ready'});
let last = '';
let ticks = 0;
const timer = setInterval(() => {
    ticks++;
    const info = findEngine();
    if (!info) return;
    const items = dump(info.c, info.count);
    if (!items.length) return;
    const key = JSON.stringify(items.slice(0, 6));
    if (key !== last) {
        last = key;
        send({type: 'cache', engine: info.e.toString(), count: info.count, items});
    }
    if (ticks > 40) clearInterval(timer);
}, 500);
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
    print('[cache-read] attached', flush=True)
    time.sleep(22)
    session.detach()


if __name__ == '__main__':
    main()
