import time

import frida


JS = r"""
const base = Process.getModuleByName('ImeService.exe').base;
let events = 0;
let lastCountCaller = -1;
let lastCountResult = null;

function caller(address) {
    const module = Process.findModuleByAddress(address);
    return {
        module: module ? module.name : null,
        offset: address.sub(module ? module.base : ptr(0)).toInt32()
    };
}

for (const rva of [0x1256DE0]) {
    try {
        Interceptor.attach(base.add(rva), {
            onEnter(args) {
                if (events++ > 300) return;
                this.result = args[0];
                const location = caller(this.returnAddress);
                const result = this.result.toString();
                if (location.offset !== lastCountCaller || result !== lastCountResult) {
                    lastCountCaller = location.offset;
                    lastCountResult = result;
                    send({type: 'count-enter', rva, result, caller: location});
                }
            }
        });
    } catch (error) {
        send({type: 'attach-error', rva, error: String(error)});
    }
}

try {
    Interceptor.attach(base.add(0x1256A80), {
        onEnter(args) {
            if (events++ > 300) return;
            send({
                type: 'insert',
                result: args[0].toString(),
                index: args[1].toInt32(),
                candidate: args[2].toString(),
                caller: caller(this.returnAddress)
            });
        }
    });
} catch (error) {
    send({type: 'attach-error', rva: 0x1256A80, error: String(error)});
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
    print("[trace] attached", flush=True)
    time.sleep(15)
    session.detach()


if __name__ == "__main__":
    main()
