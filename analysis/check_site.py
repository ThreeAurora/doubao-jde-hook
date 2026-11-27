import time

import frida


JS = r"""
const base = Process.getModuleByName('ImeService.exe').base;
const site = base.add(0x101274B);
const bytes = Array.from(new Uint8Array(Memory.readByteArray(site, 8)));
const displacement = site.add(1).readS32();
const relay = site.add(5).add(displacement);
send({
    type: 'site',
    bytes,
    relay: relay.toString(),
    protection: Memory.queryProtection(relay),
    relayBytes: Array.from(new Uint8Array(Memory.readByteArray(relay, 16))),
});
"""


def main():
    processes = [p for p in frida.get_local_device().enumerate_processes()
                 if p.name.lower() == "imeservice.exe"]
    session = frida.get_local_device().attach(processes[0].pid)
    script = session.create_script(JS)
    script.on("message", lambda message, data: print(message.get("payload", message), flush=True))
    script.load()
    time.sleep(1)
    session.detach()


if __name__ == "__main__":
    main()
