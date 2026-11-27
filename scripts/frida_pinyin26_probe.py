# -*- coding: utf-8 -*-
"""只读探针：观察豆包 Pinyin26 双拼状态的候选选择与提交。

用法：
    python frida_pinyin26_probe.py [秒数]

默认挂 15 秒。脚本只 attach，不修改目标内存；输出到 stdout。
"""

import sys
import time

import frida


PID = 2292  # ImeService.exe；启动前用 tasklist/Get-Process 核对
SELECT_CAND_RVA = 0xAE48C0
COMMIT_RVA = 0xAE1C70
SELECT_INNER_RVA = 0xAA48B0

JS = r"""
const mod = Process.getModuleByName('ImeService.exe');
const base = mod.base;
const SELECT_CAND_RVA = 0xAE48C0;
const COMMIT_RVA = 0xAE1C70;
const SELECT_INNER_RVA = 0xAA48B0;
const ENGINE_SINGLETON_RVA = 0xAA31E0;
send({type: 'module', base: base.toString(), size: mod.size});
send({type: 'select_bytes', bytes: hex(base.add(SELECT_CAND_RVA), 16)});

function u64(p) {
    try { return Memory.readU64(ptr(p)).toString(); } catch (e) { return null; }
}
function u32(p) {
    try { return Memory.readU32(ptr(p)); } catch (e) { return null; }
}
function u8(p) {
    try { return Memory.readU8(ptr(p)); } catch (e) { return null; }
}
function utf16(p, n) {
    try { return Memory.readUtf16String(ptr(p), n); } catch (e) { return null; }
}
function hex(p, n) {
    try { return Memory.readByteArray(ptr(p), n); } catch (e) { return null; }
}

function dumpState(rdx, tag) {
    const state = ptr(rdx);
    const eng = u64(state);
    const out = {
        type: tag,
        state: state.toString(),
        eng: eng,
        state_q: [],
        eng_q: [],
    };
    for (let i = 0; i < 8; i++) out.state_q.push(u64(state.add(i * 8)));
    if (eng !== null) {
        for (let i = 0; i < 16; i++) out.eng_q.push(u64(ptr(eng).add(i * 8)));
        out.eng_count = u32(ptr(eng));
        out.eng_index = u32(ptr(eng).add(0x18));
        out.eng_page = u8(ptr(eng).add(0x200));
        out.eng_1c8 = u32(ptr(eng).add(0x1c8));
        out.eng_40 = utf16(ptr(eng).add(0x40), 64);
        out.eng_40_hex = hex(ptr(eng).add(0x40), 64);
    }
    out.state_40 = utf16(state.add(0x40), 64);
    out.state_40_hex = hex(state.add(0x40), 64);
    send(out);
}

const select = base.add(SELECT_CAND_RVA);
Interceptor.attach(select, {
    onEnter(args) {
        const rdx = this.context.rdx;
        const r8 = this.context.r8;
        send({
            type: 'SelectCand.enter',
            rdx: rdx.toString(),
            r8: r8.toString(),
            r9: this.context.r9.toString(),
            rcx: this.context.rcx.toString(),
        });
        dumpState(rdx, 'SelectCand.state');
    },
    onLeave(retval) {
        send({type: 'SelectCand.leave', retval: retval.toString()});
    }
});

const commit = base.add(COMMIT_RVA);
Interceptor.attach(commit, {
    onEnter(args) {
        send({
            type: 'Commit.enter',
            rcx: this.context.rcx.toString(),
            rdx: this.context.rdx.toString(),
            r8: this.context.r8.toString(),
            r9: this.context.r9.toString(),
        });
        dumpState(this.context.rcx, 'Commit.state');
    }
});

const inner = base.add(SELECT_INNER_RVA);
Interceptor.attach(inner, {
    onEnter(args) {
        send({
            type: 'SelectInner.enter',
            rcx: this.context.rcx.toString(),
            rdx: this.context.rdx.toString(),
            r8: this.context.r8.toString(),
            r9: this.context.r9.toString(),
        });
    },
    onLeave(retval) {
        send({type: 'SelectInner.leave', retval: retval.toString()});
    }
});

let singleton_n = 0;
const singleton = base.add(ENGINE_SINGLETON_RVA);
Interceptor.attach(singleton, {
    onEnter(args) {
        singleton_n++;
        if (singleton_n <= 20) {
            send({type: 'EngineSingleton.enter', n: singleton_n,
                  rcx: this.context.rcx.toString(),
                  rdx: this.context.rdx.toString()});
        }
    }
});

let alive_n = 0;
setInterval(() => {
    alive_n++;
    if (alive_n <= 5) send({type: 'alive', n: alive_n});
}, 1000);
send({type: 'ready'});
"""


def on_message(message, data):
    if message.get("type") == "error":
        print("[JS ERROR]", message.get("description"))
        return
    payload = message.get("payload")
    if payload is None:
        print("[MSG]", message)
        return
    print(payload)


def main():
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 15.0
    device = frida.get_local_device()
    session = device.attach(PID)
    script = session.create_script(JS)
    script.on("message", on_message)
    script.load()
    print(f"[probe] attached pid={PID}, running {seconds:.0f}s")
    time.sleep(seconds)
    session.detach()
    print("[probe] detached")


if __name__ == "__main__":
    main()
