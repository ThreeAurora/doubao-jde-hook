# -*- coding: utf-8 -*-
"""Dump real ranked-result candidate objects seen by candidate_count."""

import time

import frida


JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const target = base.add(0x1053FC0);
const vtable = base.add(0x18B0DC8);
let dumped = 0;

function hex(p, size) {
    try {
        return Array.from(new Uint8Array(Memory.readByteArray(p, size)))
            .map(x => x.toString(16).padStart(2, '0')).join(' ');
    } catch (e) { return 'ERR'; }
}

Interceptor.attach(target, {
    onEnter(args) {
        if (dumped >= 6) return;
        const result = this.context.rcx;
        let engine;
        try {
            engine = result.sub(0x3a0);
            if (!engine.readPointer().equals(vtable)) return;
        } catch (e) { return; }
        let begin, end, count;
        try {
            begin = result.add(8).readPointer();
            end = result.add(0x10).readPointer();
            count = end.sub(begin).toInt32() / 8;
        } catch (e) { return; }
        if (count <= 0 || count > 100) return;
        dumped++;
        const items = [];
        for (let i = 0; i < Math.min(count, 8); i++) {
            let p;
            try { p = begin.add(i * 8).readPointer(); } catch (e) { continue; }
            const texts = [];
            for (let off = 0; off < 0x120; off += 8) {
                try {
                    const q = p.add(off).readPointer();
                    if (q.compare(ptr('0x10000')) > 0) {
                        const s = Memory.readUtf16String(q, 64);
                        if (s && s.length && /[\u4e00-\u9fff]/.test(s)) {
                            texts.push({off: '0x' + off.toString(16), s});
                        }
                    }
                } catch (e) {}
            }
            items.push({i, p: p.toString(), texts, raw: hex(p, 0x80)});
        }
        send({type: 'result', result: result.toString(), count, items});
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
    print('[result-dump] attached', flush=True)
    time.sleep(10)
    session.detach()


if __name__ == '__main__':
    main()
