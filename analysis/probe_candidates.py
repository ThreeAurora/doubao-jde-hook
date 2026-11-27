import time

import frida


JS = r"""
const base = Process.getModuleByName('DoubaoTableHook.dll').base;
const target = base.add(0x5FFB);
let calls = 0;

function textOf(candidate) {
    try {
        const pointer = candidate.add(0x198).readPointer();
        const length = candidate.add(0x248).readU32();
        if (length > 128) return null;
        return Memory.readUtf16String(pointer, length);
    } catch (error) {
        return null;
    }
}

function describe(candidate) {
    try {
        const count = candidate.add(0x118).readU64().toNumber();
        const code = [];
        for (let index = 0; index < Math.min(count, 64); index++) {
            code.push(candidate.add(0x120 + index).readU8());
        }
        return {
            pointer: candidate.toString(),
            text: textOf(candidate),
            codeCount: count,
            code,
            consumed: candidate.add(0x1f8).readU16(),
            type: candidate.add(0x27e).readU8(),
            flags: candidate.add(0x28a).readU16()
        };
    } catch (error) {
        return {pointer: candidate.toString(), error: String(error)};
    }
}

Interceptor.attach(target, {
    onEnter(args) {
        if (calls++ >= 30) return;
        const result = this.context.rcx;
        const index = this.context.edx;
        const candidate = this.context.r8;
        const begin = result.add(8).readPointer();
        const end = result.add(0x10).readPointer();
        const count = end.sub(begin).toInt32() / 8;
        const existing = [];
        for (let item = 0; item < Math.min(count, 3); item++) {
            existing.push(describe(begin.add(item * 8).readPointer()));
        }
        send({type: 'insert', index, count, existing, inserted: describe(candidate)});
    }
});
send({type: 'ready'});
"""


def main():
    processes = [
        process
        for process in frida.get_local_device().enumerate_processes()
        if process.name.lower() == "imeservice.exe"
    ]
    session = frida.get_local_device().attach(processes[0].pid)
    script = session.create_script(JS)
    script.on("message", lambda message, data: print(message.get("payload", message), flush=True))
    script.load()
    print("[candidates] attached", flush=True)
    time.sleep(25)
    session.detach()


if __name__ == "__main__":
    main()
