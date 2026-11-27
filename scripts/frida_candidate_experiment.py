# -*- coding: utf-8 -*-
"""实验：把候选列表首项替换成标记，验证豆包按列表文本还是内部索引提交。

用法：python frida_candidate_experiment.py <pid> [秒数]
运行期间在目标窗口输入一个字母，再按空格。
"""

import sys
import time

import frida


JS = r"""
const marker = 'ZZTEST';

function readUtf8(p) {
    try { return Memory.readUtf8String(ptr(p)); } catch (e) { return null; }
}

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
        const original = readUtf8(this.out);
        if (this.cap > marker.length + 1) {
            try {
                Memory.writeUtf8String(this.out, marker);
                if (!this.sel.isNull()) Memory.writeS32(this.sel, 0);
                if (!this.prev.isNull()) Memory.writeS32(this.prev, 0);
                if (!this.next.isNull()) Memory.writeS32(this.next, 0);
            } catch (e) {
                send({type: 'write-error', error: String(e)});
            }
        }
        send({
            type: 'Candidates',
            ret: retval.toInt32(),
            original: original,
            replaced: marker,
            selection: this.sel.isNull() ? null : Memory.readS32(this.sel),
        });
    }
});

const keyEvent = Module.getExportByName('doubaoime-rpc-new.dll', 'RpcPipe_KeyEvent');
Interceptor.attach(keyEvent, {
    onEnter(args) {
        this.key = args[1].toInt32();
        this.commit = args[9];
        this.commitCap = args[10].toInt32();
        this.commitLen = args[11];
        this.comp = args[12];
        this.compCap = args[13].toInt32();
    },
    onLeave(retval) {
        const originalCommit = readUtf8(this.commit);
        let overridden = false;
        if ((this.key === 32 || (this.key >= 49 && this.key <= 57)) &&
            retval.toInt32() === 3 && this.commitCap > marker.length + 1) {
            try {
                Memory.writeUtf8String(this.commit, marker);
                if (!this.commitLen.isNull()) Memory.writeS32(this.commitLen, marker.length);
                overridden = true;
            } catch (e) {
                send({type: 'commit-write-error', error: String(e)});
            }
        }
        send({
            type: 'KeyEvent',
            key: this.key,
            ret: retval.toInt32(),
            originalCommit: originalCommit,
            commit: readUtf8(this.commit),
            overridden: overridden,
            comp: readUtf8(this.comp),
        });
    }
});
send({type: 'ready'});
"""


def on_message(message, data):
    if message.get("type") == "error":
        print("[JS ERROR]", message.get("description"))
    else:
        print(message.get("payload", message))


def main():
    pid = int(sys.argv[1])
    seconds = float(sys.argv[2]) if len(sys.argv) > 2 else 30.0
    session = frida.get_local_device().attach(pid)
    script = session.create_script(JS)
    script.on("message", on_message)
    script.load()
    print(f"[experiment] attached pid={pid}, running {seconds:.0f}s")
    time.sleep(seconds)
    session.detach()
    print("[experiment] detached")


if __name__ == "__main__":
    main()
