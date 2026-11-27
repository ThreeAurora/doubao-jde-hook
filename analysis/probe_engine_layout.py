import time

import frida


JS = r"""
const base = Process.getModuleByName('ImeService.exe').base;
let sent = false;
Interceptor.attach(base.add(0x1159160), {
    onEnter(args) {
        if (sent) return;
        sent = true;
        const result = args[0];
        const engine = result.sub(0x3A0);
        const values = {};
        for (const offset of [0x378, 0x3A0, 0x6A0, 0x718, 0x720, 0x3E8]) {
            try {
                values['0x' + offset.toString(16)] = engine.add(offset).readU64().toString();
            } catch (error) {
                values['0x' + offset.toString(16)] = String(error);
            }
        }
        send({type: 'engine', result: result.toString(), engine: engine.toString(), values});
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
    print("[layout] attached", flush=True)
    time.sleep(12)
    session.detach()


if __name__ == "__main__":
    main()
