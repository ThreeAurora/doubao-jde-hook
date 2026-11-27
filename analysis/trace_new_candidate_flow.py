import time

import frida


JS = r"""
const base = Process.getModuleByName('ImeService.exe').base;
let events = 0;
let lastInput = null;

function location(address) {
    const module = Process.findModuleByAddress(address);
    return module ? module.name + '+0x' + address.sub(module.base).toString(16) : address.toString();
}

function wideString(pointer) {
    try {
        const length = pointer.add(0x10).readU64().toNumber();
        const capacity = pointer.add(0x18).readU64().toNumber();
        const data = capacity >= 8 ? pointer.readPointer() : pointer;
        return Memory.readUtf16String(data, Math.min(length, 64));
    } catch (error) {
        return null;
    }
}

function rawString(pointer) {
    try {
        const length = pointer.add(0x10).readU64().toNumber();
        const capacity = pointer.add(0x18).readU64().toNumber();
        const data = capacity >= 16 ? pointer.readPointer() : pointer;
        return Memory.readUtf8String(data, Math.min(length, 64));
    } catch (error) {
        return null;
    }
}

Interceptor.attach(base.add(0x105C410), {
    onLeave(retval) {
        if (events++ > 100) return;
        const text = rawString(retval);
        if (text === lastInput) return;
        lastInput = text;
        send({type: 'input', pointer: retval.toString(), text, caller: location(this.returnAddress)});
    }
});

Interceptor.attach(base.add(0xF12060), {
    onEnter(args) {
        if (events++ > 100) return;
        send({
            type: 'make',
            text: wideString(args[0]),
            consumed: args[2].toInt32() & 0xffff,
            caller: location(this.returnAddress)
        });
    }
});

for (const rva of [0x112BB30, 0x1159160, 0x1256A80]) {
    try {
        Interceptor.attach(base.add(rva), {
            onEnter(args) {
                if (events++ > 100) return;
                send({
                    type: 'insert',
                    rva,
                    result: args[0].toString(),
                    index: args[1].toInt32(),
                    candidate: args[2].toString(),
                    caller: location(this.returnAddress)
                });
            }
        });
    } catch (error) {
        send({type: 'attach-error', rva, error: String(error)});
    }
}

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
    print("[flow] attached", flush=True)
    time.sleep(15)
    session.detach()


if __name__ == "__main__":
    main()
