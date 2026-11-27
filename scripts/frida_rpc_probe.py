# -*- coding: utf-8 -*-
"""只读观察宿主进程里 tsf-oime-core ↔ doubaoime-rpc-new 的 RPC 协议。

用法：
    python frida_rpc_probe.py [PID] [秒数]

不指定 PID 时，依次尝试 ChatGPT / msedge 中已加载 doubaoime-rpc-new.dll 的进程。
"""

import sys
import time

import frida


JS = r"""
function findRpc() {
    try { return Process.getModuleByName('doubaoime-rpc-new.dll'); }
    catch (e) { return null; }
}
const rpcModule = findRpc();
if (!rpcModule) {
    send({type: 'no-rpc'});
} else {
    send({type: 'rpc', base: rpcModule.base.toString(), size: rpcModule.size});

    function s(p, cap) {
        if (p.isNull()) return null;
        try {
            return Memory.readUtf8String(ptr(p));
        } catch (e) { return null; }
    }
    function i32(p) {
        if (p.isNull()) return null;
        try { return Memory.readS32(ptr(p)); } catch (e) { return null; }
    }

    const keyEvent = Module.getExportByName('doubaoime-rpc-new.dll', 'RpcPipe_KeyEvent');
    Interceptor.attach(keyEvent, {
        onEnter(args) {
            this.pipe = args[0];
            this.key = args[1].toInt32();
            this.a5 = args[4].toInt32();
            this.a6 = args[5].toInt32();
            this.a7 = args[6].toInt32();
            this.a8 = args[7].toInt32();
            this.a9 = args[8].toInt32() & 0xff;
            this.commit = args[9];
            this.commitCap = args[10].toInt32();
            this.commitLen = args[11];
            this.comp = args[12];
            this.compCap = args[13].toInt32();
            this.compLen = args[14];
            this.cursor = args[15];
        },
        onLeave(retval) {
            send({
                type: 'KeyEvent',
                key: this.key,
                a5: this.a5, a6: this.a6, a7: this.a7, a8: this.a8, a9: this.a9,
                ret: retval.toInt32(),
                commit: s(this.commit, this.commitCap),
                commitLen: i32(this.commitLen),
                comp: s(this.comp, this.compCap),
                compLen: i32(this.compLen),
                cursor: i32(this.cursor),
            });
        }
    });

    const getCand = Module.getExportByName('doubaoime-rpc-new.dll', 'RpcPipe_GetCandidateListUtf8');
    Interceptor.attach(getCand, {
        onEnter(args) {
            this.out = args[1];
            this.cap = args[2].toInt32();
            this.sel = args[3];
            this.prev = args[4];
            this.next = args[5];
        },
        onLeave(retval) {
            send({
                type: 'GetCandidates',
                ret: retval.toInt32(),
                selection: i32(this.sel),
                prev: i32(this.prev),
                next: i32(this.next),
                list: s(this.out, this.cap),
            });
        }
    });

    const getComp = Module.getExportByName('doubaoime-rpc-new.dll', 'RpcPipe_GetCompTextUtf8');
    Interceptor.attach(getComp, {
        onEnter(args) {
            this.out = args[1];
            this.cap = args[2].toInt32();
            this.cursor = args[3];
        },
        onLeave(retval) {
            send({
                type: 'GetComp',
                ret: retval.toInt32(),
                text: s(this.out, this.cap),
                cursor: i32(this.cursor),
            });
        }
    });

    const getCommit = Module.getExportByName('doubaoime-rpc-new.dll', 'RpcPipe_GetCommitTextUtf8');
    Interceptor.attach(getCommit, {
        onEnter(args) {
            this.out = args[1];
            this.cap = args[2].toInt32();
        },
        onLeave(retval) {
            send({type: 'GetCommit', ret: retval.toInt32(), text: s(this.out, this.cap)});
        }
    });

    for (const name of ['RpcPipe_KeyDown', 'RpcPipe_KeyUp']) {
        const p = Module.getExportByName('doubaoime-rpc-new.dll', name);
        Interceptor.attach(p, {
            onEnter(args) {
                send({type: name, key: args[1].toInt32()});
            },
            onLeave(retval) {
                send({type: name + '.ret', ret: retval.toInt32()});
            }
        });
    }
}
"""


def message(m, d):
    if m.get("type") == "error":
        print("[JS ERROR]", m.get("description"))
    else:
        print(m.get("payload", m))


def try_pid(pid):
    try:
        session = frida.get_local_device().attach(pid)
        script = session.create_script(JS)
        script.on("message", message)
        script.load()
        return session, script
    except Exception as exc:
        print("[attach failed]", pid, exc)
        return None, None


def main():
    seconds = float(sys.argv[2]) if len(sys.argv) > 2 else 30.0
    pids = []
    if len(sys.argv) > 1:
        pids = [int(sys.argv[1])]
    else:
        pids = [p.pid for p in frida.get_local_device().enumerate_processes()
                if p.name.lower() in ('chatgpt.exe', 'chatgpt', 'msedge.exe', 'msedge')]

    for pid in pids:
        session, script = try_pid(pid)
        if session:
            print(f"[probe] attached pid={pid}, running {seconds:.0f}s")
            time.sleep(seconds)
            session.detach()
            print("[probe] detached")
            return
    print("[probe] no attachable process")


if __name__ == "__main__":
    main()
