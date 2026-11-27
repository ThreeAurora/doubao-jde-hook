import time

import frida


JS = r"""
const base = Process.getModuleByName('ImeService.exe').base;
const addresses = [
    0x829810, 0xA6ED30, 0xB388D0, 0xBA5240, 0xBA6970,
    0xEBD560, 0xEBD6F0, 0xED8550, 0xEDF000, 0xF75CC0,
    0xFA00E0, 0xFA8700, 0xFB4510, 0xFC6D40, 0xFC6FF0,
    0xFC70E0, 0xFC71F0, 0xFC72E0, 0x105C410, 0x10DDD80,
    0x10E2640, 0x10E3F50, 0x114A790, 0x116EF70
];

function inspect(pointer) {
    try {
        const length = pointer.add(0x10).readU64().toNumber();
        const capacity = pointer.add(0x18).readU64().toNumber();
        if (length > 128 || capacity > 0x100000) {
            return {pointer: pointer.toString(), length, capacity};
        }
        const data = capacity >= 16 ? pointer.readPointer() : pointer;
        const bytes = [];
        const values = [];
        for (let index = 0; index < Math.min(length, 64); index++) {
            bytes.push(data.add(index).readU8());
            values.push(data.add(index * 2).readU16());
        }
        return {pointer: pointer.toString(), length, capacity, bytes, values};
    } catch (error) {
        return {pointer: pointer.toString(), error: String(error)};
    }
}

for (const rva of addresses) {
    try {
        const getter = new NativeFunction(base.add(rva), 'pointer', []);
        send({type: 'candidate', rva, result: inspect(getter())});
    } catch (error) {
        send({type: 'candidate', rva, error: String(error)});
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
