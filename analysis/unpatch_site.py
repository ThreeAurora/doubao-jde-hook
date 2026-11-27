import time

import frida


JS = r"""
const base = Process.getModuleByName('ImeService.exe').base;
const site = base.add(0x1011B54);
Memory.protect(site, 16, 'rwx');
site.writeByteArray([0x48, 0x8d, 0x4c, 0x24, 0x20]);
Memory.protect(site, 16, 'r-x');
send({type: 'unpatched', bytes: Array.from(new Uint8Array(Memory.readByteArray(site, 8)))});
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
