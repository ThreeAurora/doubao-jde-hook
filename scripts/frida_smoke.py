# -*- coding: utf-8 -*-
"""最小 Frida 冒烟：确认能 attach、能 hook 到热点函数。"""

import time
import frida


PID = 2292

JS = r"""
const p = Module.getExportByName('kernel32.dll', 'GetTickCount');
let n = 0;
Interceptor.attach(p, {
    onEnter() {
        n++;
        if (n <= 5) send({type: 'tick', n: n});
    }
});
send({type: 'hooked', addr: p.toString()});
let alive = 0;
setInterval(() => {
    alive++;
    if (alive <= 5) send({type: 'alive', n: alive});
}, 500);
"""


def main():
    s = frida.get_local_device().attach(PID)
    sc = s.create_script(JS)
    sc.on("message", lambda m, d: print(m.get("payload", m)))
    sc.load()
    time.sleep(3)
    s.detach()
    print("detached")


if __name__ == "__main__":
    main()
