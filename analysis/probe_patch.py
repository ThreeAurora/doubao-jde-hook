import time

import frida


JS = r"""
const base = Process.getModuleByName('ImeService.exe').base;
const site = base.add(0x1011B54);
send({type: 'patch', bytes: Array.from(new Uint8Array(Memory.readByteArray(site, 16)))});
const displacement = Memory.readS32(site.add(1));
const relay = site.add(5).add(displacement);
send({type: 'relay', address: relay.toString(), bytes: Array.from(new Uint8Array(Memory.readByteArray(relay, 128)))});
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
