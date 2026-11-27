import time

import frida


JS = r"""
const base = Process.getModuleByName('ImeService.exe').base;
const addresses = [0xF9A2A0, 0x81B1B0];

function inspect(pointer) {
    try {
        const length = pointer.add(0x10).readU64().toNumber();
        const capacity = pointer.add(0x18).readU64().toNumber();
        const data = capacity >= 16 ? pointer.readPointer() : pointer;
        const bytes = [];
        const values = [];
        for (let index = 0; index < Math.min(length, 64); index++) {
            bytes.push(data.add(index).readU8());
            values.push(data.add(index * 2).readU16());
        }
        return {pointer: pointer.toString(), length, capacity, bytes, values};
    } catch (error) {
        return {error: String(error)};
    }
}

for (const rva of addresses) {
    try {
        const getter = new NativeFunction(base.add(rva), 'pointer', []);
        send({type: 'input-state', rva, result: inspect(getter())});
    } catch (error) {
        send({type: 'input-state', rva, error: String(error)});
    }
}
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
    time.sleep(1)
    session.detach()


if __name__ == "__main__":
    main()
