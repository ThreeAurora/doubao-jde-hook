# -*- coding: utf-8 -*-
"""Dump real CandidateInner code/text fields after ConvertBySysDict."""

import time

import frida


JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const target = base.add(0xEF7490);
let done = false;

function readWide(p, len) {
    try {
        if (!p || len <= 0 || len > 128) return null;
        return Memory.readUtf16String(p, len);
    } catch (e) { return null; }
}

function readCode(p, len) {
    try {
        if (len <= 0 || len > 64) return null;
        return Memory.readUtf8String(p, len);
    } catch (e) { return null; }
}

Interceptor.attach(target, {
    onEnter(args) {
        if (done) return;
        done = true;
        this.cand = Memory.readPointer(this.context.rsp.add(0x30));
    },
    onLeave(retval) {
        const begin = this.cand.add(0).readPointer();
        const end = this.cand.add(8).readPointer();
        const count = end.sub(begin).toInt32() / 8;
        const items = [];
        for (let i = 0; i < Math.min(count, 16); i++) {
            let p;
            try { p = begin.add(i * 8).readPointer(); } catch (e) { continue; }
            const codeLen = (() => { try { return p.add(0x118).readU32(); } catch (e) { return 0; } })();
            const code = readCode(p.add(0x120), codeLen);
            const textPtr = (() => { try { return p.add(0x198).readPointer(); } catch (e) { return null; } })();
            const textLen = (() => { try { return p.add(0x248).readU32(); } catch (e) { return 0; } })();
            const text = readWide(textPtr, textLen);
            const floats = [];
            for (let off = 0x200; off <= 0x250; off += 4) {
                try {
                    const f = p.add(off).readFloat();
                    if (Number.isFinite(f)) floats.push({off: '0x' + off.toString(16), f});
                } catch (e) {}
            }
            items.push({i, p: p.toString(), codeLen, code, textLen, text, floats});
        }
        send({type: 'cache', cand: this.cand.toString(), count, items});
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
    print('[cache-dump] attached', flush=True)
    time.sleep(15)
    session.detach()


if __name__ == '__main__':
    main()
