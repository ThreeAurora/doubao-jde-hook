import time

import frida


JS = r"""
const base = Process.getModuleByName('ImeService.exe').base;
let events = 0;
for (const rva of [0x1011B54, 0x1011B59, 0x101274B]) {
    try {
        Interceptor.attach(base.add(rva), {
            onEnter(args) {
                if (events++ > 40) return;
                send({type: 'site', rva, rax: this.context.rax.toString(), r15: this.context.r15.toString()});
            }
        });
    } catch (error) {
        send({type: 'error', rva, error: String(error)});
    }
}
try {
    Interceptor.attach(base.add(0x1159160), {
        onEnter(args) {
            if (events++ > 40) return;
            send({type: 'insert', result: args[0].toString(), index: args[1].toInt32()});
        }
    });
} catch (error) {
    send({type: 'error', rva: 0x1159160, error: String(error)});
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
    print("[site] attached", flush=True)
    time.sleep(12)
    session.detach()


if __name__ == "__main__":
    main()
