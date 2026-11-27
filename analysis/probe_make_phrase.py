import time

import frida


JS = r"""
const mod = Process.getModuleByName('DoubaoTableHook.dll');
const base = mod.base;
const target = base.add(0x5FDC);
let n = 0;

function readString(object, wide) {
    try {
        const length = object.add(0x10).readU64().toNumber();
        const capacity = object.add(0x18).readU64().toNumber();
        if (length < 0 || length > 128) return null;
        const unit = wide ? 2 : 1;
        const localCapacity = 16 / unit - 1;
        const pointer = capacity >= 16 / unit ? object.readPointer() : object;
        return wide ? Memory.readUtf16String(pointer, length)
                    : Memory.readUtf8String(pointer, length);
    } catch (error) {
        return null;
    }
}

function u16s(object) {
    try {
        const begin = object.readPointer();
        const end = object.add(8).readPointer();
        const count = end.sub(begin).toInt32() / 2;
        if (count < 0 || count > 64) return null;
        const values = [];
        for (let index = 0; index < count; index++) {
            values.push(begin.add(index * 2).readU16());
        }
        return {count, values};
    } catch (error) {
        return null;
    }
}

function rawValues(object) {
    try {
        const length = object.add(0x10).readU64().toNumber();
        const capacity = object.add(0x18).readU64().toNumber();
        if (length < 0 || length > 128) return null;
        const pointer = capacity >= 8 ? object.readPointer() : object;
        const values = [];
        for (let index = 0; index < length; index++) {
            values.push(pointer.add(index * 2).readU16());
        }
        return {length, capacity, values};
    } catch (error) {
        return null;
    }
}

Interceptor.attach(target, {
    onEnter(args) {
        if (n++ >= 240) return;
        this.raw = rawValues(this.context.r9);
        const caller = this.returnAddress;
        const module = Process.findModuleByAddress(caller);
        send({
            type: 'mp',
            n,
            text: readString(this.context.rcx, true),
            consumed: this.context.r8.toInt32() & 0xffff,
            raw: this.raw,
            syllables: u16s(this.context.rdx),
            caller: module ? module.name : null,
            callerOffset: caller.sub(module ? module.base : ptr(0)).toInt32()
        });
    },
    onLeave(retval) {
        if (!retval.isNull() && n <= 240) {
            try {
                const count = retval.add(0x118).readU64().toNumber();
                const code = [];
                for (let index = 0; index < Math.min(count, 64); index++) {
                    code.push(retval.add(0x120 + index).readU8());
                }
                send({
                    type: 'candidate',
                    n,
                    text: readString(this.context.rcx, true),
                    candidate: retval.toString(),
                    codeCount: count,
                    code,
                    consumed: retval.add(0x1f8).readU16()
                });
            } catch (error) {}
        }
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
    if not processes:
        raise SystemExit("ImeService not running")
    session = frida.get_local_device().attach(processes[0].pid)
    script = session.create_script(JS)
    script.on("message", lambda message, data: print(message.get("payload", message), flush=True))
    script.load()
    print("[mp] attached", flush=True)
    time.sleep(25)
    session.detach()


if __name__ == "__main__":
    main()
