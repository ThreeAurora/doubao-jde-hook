# -*- coding: utf-8 -*-
"""Load the live18 hook DLL into running ChatGPT processes and install hooks."""

import frida


DLL = r"E:\CCSpace\projects\2026\09\豆包五笔词表逆向\doubao-hook-next\dist\x64-live26\DoubaoTableHook.dll"

JS = r"""
const load = new NativeFunction(Module.getExportByName('kernel32.dll', 'LoadLibraryW'),
                                'pointer', ['pointer']);
const path = Memory.allocUtf16String(%DLL%);
const handle = load(path);
send({type: 'load', handle: handle.toString()});
if (!handle.isNull()) {
    try {
        const getProc = new NativeFunction(
            Module.getExportByName('kernel32.dll', 'GetProcAddress'),
            'pointer', ['pointer', 'pointer']);
        const proc = getProc(handle, Memory.allocUtf8String('DoubaoTableHookProc'));
        const call = new NativeFunction(proc, 'pointer', ['int', 'pointer', 'pointer']);
        const result = call(0, ptr(0), ptr(0));
        send({type: 'installed', proc: proc.toString(), result: result.toString()});
    } catch (e) {
        send({type: 'install-error', error: String(e)});
    }
}
"""


def main():
    targets = [p for p in frida.get_local_device().enumerate_processes()
               if p.name.lower() in ("chatgpt.exe", "msedge.exe")]
    print("targets:", [(p.pid, p.name) for p in targets])
    for proc in targets:
        try:
            session = frida.get_local_device().attach(proc.pid)
            script = session.create_script(JS.replace("%DLL%", repr(DLL)))
            script.on("message", lambda m, d: print(m.get("payload", m)))
            script.load()
            print("injected", proc.pid)
            session.detach()
        except Exception as exc:
            print("failed", proc.pid, exc)


if __name__ == "__main__":
    main()
