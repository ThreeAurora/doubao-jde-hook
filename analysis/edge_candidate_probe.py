# -*- coding: utf-8 -*-
"""Log the candidate list each client process actually receives from doubao.

Usage: python analysis/edge_candidate_probe.py --pids 123,456 --seconds 1800
"""

import argparse
import datetime
import pathlib
import threading
import time

import frida


JS = r"""
const module = Process.findModuleByName('doubaoime-rpc-new.dll');
if (!module) {
    send({type: 'error', message: 'module missing'});
} else {
    function hook(name, kind) {
        let fn = null;
        try { fn = module.getExportByName(name); } catch (e) { return; }
        Interceptor.attach(fn, {
            onEnter(args) {
                this.output = args[1];
                this.selected = args[3];
            },
            onLeave(ret) {
                let selected = -1;
                let text = '';
                try { selected = this.selected.readS32(); } catch (e) {}
                try { text = this.output.readUtf8String(); } catch (e) {}
                send({type: kind, selected, text});
            }
        });
    }
    hook('RpcPipe_GetCandidateListUtf8', 'candidates');
    hook('RpcPipe_GetCompTextUtf8', 'comp');
    send({type: 'ready'});
}
"""


def attach_one(pid, log_path, stop_event):
    try:
        session = frida.get_local_device().attach(pid)
    except Exception as error:
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write("attach failed pid=%d %s\n" % (pid, error))
        return

    script = session.create_script(JS)

    def on_message(message, data):
        payload = message.get("payload", message)
        if not isinstance(payload, dict):
            return
        kind = payload.get("type")
        if kind == "ready":
            with log_path.open("a", encoding="utf-8") as handle:
                handle.write("%s probe ready pid=%d\n" % (
                    datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3], pid))
            return
        if kind not in ("candidates", "comp"):
            return
        text = payload.get("text", "").replace("\r", "").replace("\n", "|")
        if len(text) > 400:
            text = text[:400] + "..."
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write("%s pid=%d %s selected=%s text=%s\n" % (
                datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                pid, kind, payload.get("selected"), text))

    script.on("message", on_message)
    try:
        script.load()
    except Exception as error:
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write("load failed pid=%d %s\n" % (pid, error))
        session.detach()
        return
    try:
        while not stop_event.is_set():
            time.sleep(0.5)
    finally:
        session.detach()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--pid", type=int, default=None)
    parser.add_argument("--pids", default=None, help="comma separated process ids")
    parser.add_argument("--seconds", type=int, default=1800)
    parser.add_argument("--log", default=str(pathlib.Path(__file__).with_name("edge_candidates.log")))
    args = parser.parse_args()

    log_path = pathlib.Path(args.log)
    pids = []
    if args.pid:
        pids.append(args.pid)
    if args.pids:
        pids.extend(int(item) for item in args.pids.split(",") if item.strip())
    if not pids:
        raise SystemExit("need --pid or --pids")

    stop_event = threading.Event()
    threads = []
    for pid in pids:
        thread = threading.Thread(target=attach_one, args=(pid, log_path, stop_event),
                                  daemon=True)
        thread.start()
        threads.append(thread)
    try:
        time.sleep(args.seconds)
    finally:
        stop_event.set()
        for thread in threads:
            thread.join(timeout=2)


if __name__ == "__main__":
    main()
