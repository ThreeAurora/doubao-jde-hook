import time

import frida


JS = r"""
const base = Process.getModuleByName('ImeService.exe').base;
for (const rva of [0xED5760, 0x78E8A0]) {
    try {
        const object = Memory.alloc(32);
        Memory.writeU64(object.add(0x18), 7);
        const text = Memory.allocUtf16String('测试');
        const assign = new NativeFunction(base.add(rva), 'pointer', ['pointer', 'pointer', 'uint64']);
        const result = assign(object, text, 2);
        const length = object.add(0x10).readU64().toNumber();
        const capacity = object.add(0x18).readU64().toNumber();
        const data = capacity >= 8 ? object.readPointer() : object;
        send({type: 'assign', rva, result: result.toString(), length, capacity, text: Memory.readUtf16String(data, length)});
    } catch (error) {
        send({type: 'assign', rva, error: String(error)});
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
