from __future__ import annotations
import argparse
import os
import sys
from pathlib import Path
from . import config
def register(add) -> None:
    sp = add("shell", "interactive shell in the guest (toolbox on PATH, Ctrl-] to leave)")
    sp.set_defaults(func=cmd_shell)
    sp = add("console", "guest serial console (the same console as shell, plus kernel and service output)")
    sp.set_defaults(func=cmd_shell)
    sp = add("exec", "run a command in the guest", aliases=("x",))
    sp.add_argument("-t", "--timeout", type=float, default=30.0, metavar="SECS", help="seconds to wait (default 30)")
    sp.add_argument("-w", "--cwd", default="/", help="working directory")
    sp.add_argument("cmd", nargs=argparse.REMAINDER, help="command")
    sp.set_defaults(func=cmd_exec)
    sp = add("put", "copy a host file into the guest (temporary, not in the patch ledger; yamato patch file keeps it)")
    sp.add_argument("local", help="host file")
    sp.add_argument("remote", help="path in the guest")
    sp.add_argument("-m", "--mode", default="755", help="mode (octal, default 755)")
    sp.set_defaults(func=cmd_put)
    sp = add("get", "copy a file out of the guest")
    sp.add_argument("remote", help="path in the guest")
    sp.add_argument("local", nargs="?", help="host path (default: stdout)")
    sp.set_defaults(func=cmd_get)
    sp = add("ps", "processes in the guest")
    sp.set_defaults(func=cmd_ps)
    sp = add("port", "port forwards: yamato port | port add HOST:GUEST | port del HOST")
    sp.add_argument("action", nargs="?", choices=("add", "del", "rm"))
    sp.add_argument("spec", nargs="?", help="add: HOST:GUEST[:GUEST_ADDR]; del: HOST")
    sp.add_argument("--proto", default="tcp", choices=("tcp", "udp"))
    sp.set_defaults(func=cmd_port)
    sp = add("nvram", "NVRAM: nvram | get KEY | set KEY VALUE | del KEY (set and del go into the patch ledger)")
    sp.add_argument("args", nargs="*")
    sp.set_defaults(func=cmd_nvram)
    sp = add("logs", "last lines of the guest serial log")
    sp.add_argument("-n", "--lines", type=int, default=60, help="lines to show (default 60)")
    sp.add_argument("-f", "--follow", action="store_true", help="keep following (Ctrl-C to leave)")
    sp.set_defaults(func=cmd_logs)
def _guest(args: argparse.Namespace):
    from . import boot
    from .cli import project_of
    project = project_of(args)
    emu, agent = boot.ensure_running(project)
    return project, emu, agent
def cmd_shell(args: argparse.Namespace) -> int:
    from . import boot
    from .cli import project_of
    project = project_of(args)
    emu, _ = boot.ensure_running(project)
    sys.stdout.flush()
    sys.stderr.flush()
    emu_bin = config.emu_binary()
    os.execv(str(emu_bin), [str(emu_bin), "console", "--sock", str(emu.console_sock)])
    return 0
def cmd_exec(args: argparse.Namespace) -> int:
    from .ui import die, warn
    if not args.cmd:
        die("no command. e.g. yamato exec ls -la /etc")
    _project, _emu, agent = _guest(args)
    r = agent.run(" ".join(args.cmd), cwd=args.cwd, timeout_ms=int(args.timeout * 1000))
    sys.stdout.buffer.write(r.out)
    sys.stdout.buffer.flush()
    if r.timed_out:
        warn(f"command exceeded {args.timeout:g}s, killed in the guest")
    elif r.signal:
        warn(f"command ended with {r.signal}")
    return r.rc if 0 <= r.rc <= 255 else 1
def cmd_put(args: argparse.Namespace) -> int:
    from .ui import ok
    local = Path(args.local).expanduser()
    _project, _emu, agent = _guest(args)
    data = local.read_bytes()
    agent.put(args.remote, data, mode=int(args.mode, 8))
    ok(f"{local} → {args.remote} ({len(data)} bytes)")
    return 0
def cmd_get(args: argparse.Namespace) -> int:
    from .ui import ok
    _project, _emu, agent = _guest(args)
    data = agent.get(args.remote)
    if args.local:
        Path(args.local).expanduser().write_bytes(data)
        ok(f"{args.remote} → {args.local} ({len(data)} bytes)")
    else:
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    return 0
def cmd_ps(args: argparse.Namespace) -> int:
    from .ui import table
    _project, _emu, agent = _guest(args)
    procs = sorted(agent.procs(), key=lambda p: p.pid)
    table([[p.pid, p.ppid, p.state, p.cmdline] for p in procs], ["PID", "PPID", "S", "COMMAND"])
    return 0
def cmd_port(args: argparse.Namespace) -> int:
    from .cli import project_of
    from .emu import Emu, EmuError
    from .ui import bad, die, info, ok, table
    project = project_of(args)
    emu = Emu(project)
    action = args.action or "list"
    if action == "del":
        action = "rm"
    if action == "list":
        st = emu.status()
        live = bool(st and st.get("running"))
        if live:
            rules = [r for r in st.get("hostfwd", []) if r.get("guest_port") != config.AGENT_PORT]
        else:
            saved = project.meta.get("ports", []) + project.meta.get("auto_ports", [])
            rules = [
                {
                    "proto": p.get("proto", "tcp"),
                    "host_port": p["host"],
                    "guest_port": p["guest"],
                    "rule": f"{p.get('proto', 'tcp')} 127.0.0.1:{p['host']} -> {p.get('guest_addr', config.MGMT_IP)}:{p['guest']}",
                }
                for p in saved
            ]
        if rules:
            table([[r["rule"], "yes" if live else "next boot"] for r in rules], ["forward", "live"])
        else:
            info("no port forwards. add one: yamato port add 8080:80")
        return 0
    if not args.spec:
        die("add takes HOST:GUEST, del takes HOST")
    if action == "add":
        parts = args.spec.split(":")
        if len(parts) not in (2, 3) or not all(p.isdigit() for p in parts[:2]):
            die("format is HOST:GUEST[:GUEST_ADDR], e.g. 8080:80")
        host_port, guest_port = int(parts[0]), int(parts[1])
        saved = {**{"proto": args.proto, "host": host_port, "guest": guest_port}, **({"guest_addr": parts[2]} if len(parts) == 3 else {})}
        if emu.running():
            params = {"proto": args.proto, "host_port": host_port, "guest_port": guest_port}
            if saved.get("guest_addr"):
                params["guest_addr"] = saved["guest_addr"]
            try:
                emu.request("hostfwd_add", **params)
            except EmuError as e:
                die(f"cannot add: {e}")
        ports = project.meta.setdefault("ports", [])
        if not any(p["host"] == host_port and p.get("proto", "tcp") == args.proto for p in ports):
            ports.append(saved)
        project.save()
        ok(f"{args.proto} 127.0.0.1:{host_port} → guest:{guest_port}" + ("" if emu.running() else " (next boot)"))
        return 0
    if not args.spec.isdigit():
        die("del takes a host port")
    host_port = int(args.spec)
    if emu.running():
        try:
            emu.request("hostfwd_remove", proto=args.proto, host_port=host_port)
        except EmuError as e:
            bad(f"not removed from qemu: {e}")
    for key in ("ports", "auto_ports"):
        saved = project.meta.setdefault(key, [])
        saved[:] = [p for p in saved if not (p["host"] == host_port and p.get("proto", "tcp") == args.proto)]
    project.save()
    ok(f"removed {args.proto}/{host_port}")
    return 0
def cmd_nvram(args: argparse.Namespace) -> int:
    from . import ledger
    from .ui import bad, die, info
    project, _emu, agent = _guest(args)
    a = args.args
    if not a or a[0] == "list":
        nv = agent.nvall()
        if not nv:
            info("no NVRAM keys in the guest")
        for k in sorted(nv):
            print(f"  {k} = {nv[k].decode('utf-8', 'replace')}")
        return 0
    if a[0] == "get" and len(a) == 2:
        v = agent.nvget(a[1])
        if v is None:
            die(f"no NVRAM key {a[1]}")
        sys.stdout.buffer.write(v)
        sys.stdout.buffer.flush()
        return 0
    if a[0] == "set" and len(a) == 3:
        agent.nvset(a[1], a[2])
        for p in project.patches():
            if p["kind"] == "nvram" and p["data"].get("key") == a[1]:
                p["data"]["value"] = a[2]
                project.save()
                break
        else:
            project.add_patch("nvram", f"NVRAM {a[1]} = {a[2]}", {"key": a[1], "value": a[2]}, source="nvram-set")
        ledger.sync_share(project)
        info(f"{a[1]} = {a[2]} (set, recorded in the patch ledger)")
        return 0
    if a[0] == "del" and len(a) == 2:
        agent.nvdel(a[1])
        for p in [p for p in project.patches() if p["kind"] == "nvram" and p["data"].get("key") == a[1]]:
            project.remove_patch(p["id"])
        ledger.sync_share(project)
        info(f"deleted {a[1]}")
        return 0
    bad("usage: yamato nvram [list | get KEY | set KEY VALUE | del KEY]")
    return 2
def cmd_logs(args: argparse.Namespace) -> int:
    from .cli import project_of
    from .emu import Emu
    from .util import tail_text
    project = project_of(args)
    emu = Emu(project)
    if args.follow:
        sys.stdout.flush()
        emu_bin = config.emu_binary()
        os.execv(str(emu_bin), [str(emu_bin), "console", "--sock", str(emu.console_sock), "--no-raw"])
        return 0
    text = emu.serial_tail(600000) if emu.running() else tail_text(project.paths.serial_log, 600000)
    lines = [ln.rstrip() for ln in text.splitlines() if ln.strip()]
    for ln in lines[-args.lines :]:
        print(ln)
    return 0
