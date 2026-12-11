from __future__ import annotations
import argparse
import base64
import os
import re
import shlex
import subprocess
import time
from pathlib import Path
from .util import run
_KEY_OF = {"nvram": "key", "file": "path", "device": "path", "stub": "path", "service": "name"}
USAGE = (
    "yamato patch nvram KEY VALUE\n"
    "yamato patch [--keep] nvram KEY VALUE         the firmware may not change it during early boot\n"
    "yamato patch --unset nvram KEY                the key reads as missing (NULL, not an empty string)\n"
    "yamato patch [--from HOSTFILE] [-m MODE] file GUESTPATH\n"
    "yamato patch device GUESTPATH c|b MAJOR MINOR\n"
    "yamato patch stub GUESTPATH RULE...\n"
    "yamato patch [--phase pre|post] command CMD\n"
    "yamato patch service NAME STARTCMD\n"
    "options go before or after the kind; for command / service they go before CMD, later ones are CMD's own."
)
GDB_USAGE = (
    "yamato gdb <name|pid> [-ex CMD...] [--batch]          attach to a running process\n"
    "yamato gdb <name|guest path> --start [-ex CMD...]     start it under gdbserver, stopped at the first instruction\n"
    "yamato gdb --kernel                                     debug the guest kernel\n"
    "other arguments go to pwndbg (-ex, --batch, -c ...). Ctrl-C goes to gdb, leave with quit.\n"
    "leaving gdb detaches and the program keeps running; to stop a --start one, kill it in gdb."
)
def register(add) -> None:
    sp = add("patches", "list the patch ledger")
    sp.set_defaults(func=cmd_patches)
    sp = add("unpatch", "remove a patch: unpatch p003")
    sp.add_argument("id", help="patch id (yamato patches)")
    sp.add_argument("--reboot", action="store_true", help="reboot the guest right away so it takes effect")
    sp.set_defaults(func=cmd_unpatch)
    sp = add("patch", "add a patch to the ledger (replayed on every boot)", description=USAGE)
    sp.formatter_class = argparse.RawDescriptionHelpFormatter
    sp.add_argument("args", nargs=argparse.REMAINDER, help="the patch, see the usage above")
    sp.add_argument("--from", dest="src", metavar="HOSTFILE", help="file: content of this host file (default: the guest's file opens in an editor)")
    sp.add_argument("-m", "--mode", help="mode of a file / device patch, octal")
    sp.add_argument("--phase", choices=("pre", "post"), default="post", help="command: run before or after boot")
    sp.add_argument("--keep", action="store_true", help="nvram: the firmware may not reset this key to defaults during boot")
    sp.add_argument("--unset", action="store_true", help="nvram: treat the key as missing (reads NULL, not an empty string)")
    sp.add_argument("--desc", help="description")
    sp.add_argument("--no-apply", action="store_true", help="ledger only, do not apply it to the running guest")
    sp.add_argument("--force", action="store_true", help="replace the patch that already changes the same thing")
    sp.set_defaults(func=cmd_patch)
    sp = add("services", "daemons: services | services start|stop|restart|logs|ignore|unignore NAME")
    sp.add_argument("action", nargs="?", choices=("start", "stop", "restart", "logs", "ignore", "unignore"))
    sp.add_argument("name", nargs="?", help="daemon name, a prefix is enough")
    sp.add_argument("-n", "--lines", type=int, default=40, help="lines for logs (default 40)")
    sp.set_defaults(func=cmd_services)
    sp = add("doctor", "why a daemon does not start: binary and libraries, logs, unset NVRAM keys, a trial run, strace")
    sp.add_argument("target", help="daemon name, process name or guest path")
    sp.add_argument("--strace", action="store_true", help="trace it even if it is running")
    sp.add_argument("--seconds", type=float, default=8.0, help="how long to run it, untraced (default 8)")
    sp.add_argument("-n", "--lines", type=int, default=30, help="log lines (default 30)")
    sp.set_defaults(func=cmd_doctor)
    sp = add("repair", "run the repair rules (yamato run does this too)")
    sp.add_argument("--reboot", action="store_true", help="reboot the guest after patching and audit again")
    sp.set_defaults(func=cmd_repair)
    sp = add("reboot", "let the firmware reboot itself (QEMU stays up; ledger changes to NVRAM and stubs are not reloaded, use yamato repair --reboot)")
    sp.set_defaults(func=cmd_reboot)
    sp = add("gdb", "debug a guest program with pwndbg: gdb <name|pid> [--start] [-ex CMD...] [--batch]; gdb --kernel for the kernel")
    sp.add_argument("rest", nargs=argparse.REMAINDER, help=" ".join(GDB_USAGE.split()))
    sp.set_defaults(func=cmd_gdb)
def _guest(args: argparse.Namespace):
    from . import boot
    from .cli import project_of
    project = project_of(args)
    _emu, agent = boot.ensure_running(project, wait_services=True)
    return project, agent
_OPT_ARG = {"--from": "src", "-m": "mode", "--mode": "mode", "--phase": "phase", "--desc": "desc"}
_OPT_FLAG = {"--keep": "keep", "--unset": "unset", "--no-apply": "no_apply", "--force": "force"}
def split_opts(kind: str, argv: list[str], args: argparse.Namespace) -> list[str]:
    from .ui import die
    free_form = kind in ("command", "service")
    pos: list[str] = []
    i = 0
    while i < len(argv):
        tok = argv[i]
        name, has_eq, value = tok.partition("=")
        if tok == "--":
            pass
        elif name in _OPT_FLAG and not has_eq:
            setattr(args, _OPT_FLAG[name], True)
        elif name in _OPT_ARG:
            if not has_eq:
                i += 1
                if i >= len(argv):
                    die(f"{name} needs a value")
                value = argv[i]
            if name == "--phase" and value not in ("pre", "post"):
                die("--phase is pre or post")
            setattr(args, _OPT_ARG[name], value)
        else:
            pos.append(tok)
            if free_form:
                pos += argv[i + 1 :]
                break
        i += 1
    return pos
def cmd_patches(args: argparse.Namespace) -> int:
    from .cli import project_of
    from .ui import info, table
    project = project_of(args)
    rows = [[p["id"], p["kind"], p.get("source", ""), p.get("when", ""), p.get("desc", "")] for p in project.patches()]
    if rows:
        table(rows, ["id", "kind", "source", "when", "description"])
    else:
        info("no patches")
    return 0
def cmd_unpatch(args: argparse.Namespace) -> int:
    from . import ledger
    from .cli import project_of
    from .emu import Emu
    from .ui import die, info
    project = project_of(args)
    entry = project.remove_patch(args.id)
    if entry is None:
        die(f"no patch {args.id}")
    ledger.sync_share(project)
    live = Emu(project).running()
    what = "not replayed on the next boot"
    if entry["kind"] == "nvram" and live:
        _project, agent = _guest(args)
        agent.nvdel(entry["data"]["key"])
        what += ", deleted in the guest"
    elif entry["kind"] in ("file", "device") and live:
        what += "; what it already changed in the guest goes away after a reboot"
    info(f"removed {entry['id']} ({entry['desc']}): {what}")
    if args.reboot and live:
        from . import boot
        Emu(project).stop()
        boot.bring_up(project)
    return 0
def cmd_patch(args: argparse.Namespace) -> int:
    from . import ledger
    from .ui import die, ok
    argv = list(args.args)
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        die("usage:\n  " + USAGE.replace("\n", "\n  "))
    kind, rest = argv[0], split_opts(argv[0], argv[1:], args)
    if kind not in _KEY_OF and kind != "command":
        die(f"unknown patch kind {kind}: nvram / file / device / stub / command / service")
    project, agent = _guest(args)
    data: dict
    target = None
    if kind == "nvram":
        if not rest or len(rest) < (1 if args.unset else 2):
            die("patch nvram takes KEY and VALUE (--unset only KEY)")
        target = rest[0]
        data = {"key": rest[0]}
        if args.unset:
            data["unset"] = True
            desc = args.desc or f"NVRAM {rest[0]} unset"
        else:
            data["value"] = " ".join(rest[1:])
            if args.keep:
                data["keep"] = True
            desc = args.desc or f"NVRAM {rest[0]} = {data['value']}" + (" (kept during boot)" if args.keep else "")
    elif kind == "file":
        if len(rest) != 1:
            die("patch file takes one guest path; the content comes from --from")
        content, mode = _file_content(project, agent, rest[0], args)
        data = {"path": rest[0], "mode": f"{mode:o}", "content_b64": base64.b64encode(content).decode()}
        desc = args.desc or f"replace {rest[0]}"
        target = rest[0]
    elif kind == "device":
        if len(rest) != 4 or rest[1] not in ("c", "b") or not rest[2].isdigit() or not rest[3].isdigit():
            die("patch device takes: PATH c|b MAJOR MINOR")
        data = {"path": rest[0], "type": rest[1], "major": int(rest[2]), "minor": int(rest[3]), "mode": args.mode or "600"}
        desc = args.desc or f"device node {rest[0]}"
        target = rest[0]
    elif kind == "stub":
        if len(rest) < 2:
            die("patch stub takes: PATH RULE... (rule syntax: comments in guest/stubs.conf)")
        data = {"path": rest[0], "rules": rest[1:]}
        desc = args.desc or f"stub {rest[0]}: {'; '.join(rest[1:])}"
        target = rest[0]
    elif kind == "command":
        if not rest:
            die("patch command takes the command to run")
        data = {"phase": args.phase, "line": shlex.join(rest)}
        desc = args.desc or f"run {'before' if args.phase == 'pre' else 'after'} boot: {data['line']}"
    else:
        if len(rest) < 2:
            die("patch service takes: NAME STARTCMD")
        data = {"name": rest[0], "command": shlex.join(rest[1:])}
        desc = args.desc or f"service {rest[0]}: {data['command']}"
        target = rest[0]
    old = [p for p in project.patches() if target is not None and p["kind"] == kind and p["data"].get(_KEY_OF[kind]) == target]
    if old and not args.force:
        die(f"already patched there: {', '.join(p['id'] for p in old)}. add --force to replace")
    for p in old:
        project.remove_patch(p["id"])
    entry = project.add_patch(kind, desc, data)
    ledger.sync_share(project)
    if not args.no_apply:
        ledger.apply_live(project, agent, kind, data)
    ok(f"recorded {entry['id']} ({desc})" + (" (not applied)" if args.no_apply else ""))
    return 0
def _file_content(project, agent, path: str, args: argparse.Namespace) -> tuple[bytes, int]:
    from .agent import AgentError
    from .ui import die, info
    want = int(args.mode, 8) if args.mode else None
    if args.src:
        return Path(args.src).expanduser().read_bytes(), want or 0o755
    try:
        original = agent.get(path)
        mode = int(agent.stat(path).get("mode", "755"), 8)
    except AgentError:
        original, mode = b"", 0o755
        info(f"{path} is not in the guest, starting from an empty file")
    work = project.dir / "patches"
    work.mkdir(exist_ok=True)
    scratch = work / (path.strip("/").replace("/", "__") or "file")
    scratch.write_bytes(original)
    subprocess.run([os.environ.get("EDITOR") or "vi", str(scratch)])
    content = scratch.read_bytes()
    if content == original and original:
        die("unchanged, nothing recorded")
    return content, want or mode
def _units(project, agent) -> list:
    from . import inventory
    return inventory.boot_units(project.paths.rootfs) + inventory.service_units(agent)
def _start_command(project, agent, name: str) -> str:
    seen = agent.seen.get(name)
    if seen and seen.cmdline:
        return seen.cmdline
    for u in _units(project, agent):
        if name in u.daemons:
            return u.start
    return name
def _enforce_stopped(project, agent) -> None:
    stopped = set(project.meta.get("services_stopped", []))
    mine = [p for p in agent.procs() if p.name in stopped]
    for p in mine:
        agent.kill(p.pid, 15)
    if mine:
        time.sleep(1)
        for p in agent.procs():
            if p.name in stopped:
                agent.kill(p.pid, 9)
def _match(names: list[str], want: str) -> str:
    from .ui import die
    if want in names:
        return want
    hits = [n for n in names if n.startswith(want)]
    die(f"no daemon named '{want}'" + (f" (several start that way: {', '.join(hits)})" if len(hits) > 1 else ""))
    return hits[0]
def cmd_services(args: argparse.Namespace) -> int:
    from . import audit, inventory
    from .emu import Emu
    from .ui import bad, info, ok, table
    project, agent = _guest(args)
    action = args.action or "list"
    _enforce_stopped(project, agent)
    rep = audit.services_report(project, agent)
    procs = agent.procs()
    stopped = project.meta.setdefault("services_stopped", [])
    if action == "list":
        rows = [
            [name, "stopped" if name in stopped else "running", ",".join(str(p.pid) for p in procs if p.name == name), agent.seen[name].cmdline]
            for name in rep["daemons"]
        ]
        rows += [[s.name, "not running", "-", s.cmdline] for s in rep["gone"]]
        rows += [[n, "ignored", "-", agent.seen[n].cmdline if n in agent.seen else rep["expected"].get(n, "")] for n in rep["ignored"]]
        table(rows, ["daemon", "state", "pids", "command line"])
        info("in the boot scripts: " + " ".join(sorted(rep["expected"])))
        return 0
    name = _match(
        sorted(set(rep["daemons"]) | {s.name for s in rep["gone"]} | set(rep["expected"]) | set(rep["ignored"])), args.name or ""
    )
    if action in ("ignore", "unignore"):
        ignored = project.meta.setdefault("services_ignored", [])
        if action == "ignore" and name not in ignored:
            ignored.append(name)
        elif action == "unignore" and name in ignored:
            ignored.remove(name)
        project.save()
        info(f"{'ignored by the audit' if action == 'ignore' else 'reported again'}: {name}")
        return 0
    if action == "stop":
        if name not in stopped:
            stopped.append(name)
            project.save()
        _enforce_stopped(project, agent)
        ok(f"stopped {name}; the firmware bringing it back gets it killed again (yamato services start {name})")
    elif action in ("start", "restart"):
        if action == "restart" and name not in stopped:
            stopped.append(name)
            _enforce_stopped(project, agent)
        if name in stopped:
            stopped.remove(name)
            project.save()
        cmd = inventory.firmware_command(project.paths.rootfs, _start_command(project, agent, name))
        agent.run(f"cd /; ({cmd}) </dev/null >/dev/null 2>&1 &", timeout_ms=10000)
        time.sleep(2)
        pids = [str(p.pid) for p in agent.procs() if p.name == name]
        (ok if pids else bad)(f"ran: {cmd}" + (f"    running, pid {','.join(pids)}" if pids else f"    not running: yamato doctor {name}"))
    else:
        text = agent.run(f"grep -a -i '{name}' /tmp/syslog.log /var/log/messages 2>/dev/null | tail -n {args.lines}").text
        print(text or "(nothing in the guest logs)")
        lines = [ln for ln in Emu(project).serial_tail(4 << 20).splitlines() if name in ln]
        for ln in lines[-args.lines :]:
            print(ln)
    agent.save_seen()
    return 0
_LIB_DIRS = ("lib", "usr/lib", "lib64", "usr/local/lib", "opt/lib")
_FAIL_LINE = re.compile(r"^(?:\d+\s+)?(\w+)\((.*)\)\s+=\s+-1\s+(\w+)")
_EXIT_LINE = re.compile(r"^(?:(\d+)\s+)?\+\+\+ (?:exited with (\d+)|killed by (\w+)) \+\+\+")
_KERNEL_GAP = re.compile(r"^(?:\d+\s+)?((?:set|get)sockopt|socket)\((.*)\)\s+=\s+-1\s+(ENOPROTOOPT|EOPNOTSUPP|ENOTTY|EPROTONOSUPPORT|EAFNOSUPPORT)\b")
_FORK_LINE = re.compile(r"^(\d+)\s+(?:(?:fork|vfork|clone2?)\(|<\.\.\. (?:fork|vfork|clone2?) resumed>).*\)\s+=\s+(\d+)\s*$")
_EXEC_LINE = re.compile(r"^(\d+)\s+execve\(\"([^\"]+)\"")
def _service_trace(lines: list[str], name: str, follow: bool) -> tuple[list[str], tuple | None]:
    if not follow:
        family = {""}
    else:
        family = {m.group(1) for ln in lines if (m := _EXEC_LINE.match(ln)) and os.path.basename(m.group(2)) == name}
        family = family or {lines[0].split()[0]}
    kids: dict[str, list[str]] = {}
    for ln in lines:
        if m := _FORK_LINE.match(ln):
            kids.setdefault(m.group(1), []).append(m.group(2))
    todo = list(family)
    while todo:
        for kid in kids.get(todo.pop(), []):
            if kid not in family:
                family.add(kid)
                todo.append(kid)
    exits = [(i, m.groups()) for i, ln in enumerate(lines) if (m := _EXIT_LINE.match(ln)) and (m.group(1) or "") in family]
    if {pid or "" for _i, (pid, _code, _sig) in exits} != family:
        return [ln for ln in lines if _line_pid(ln) in family], None
    ei, end = max(exits)
    return [ln for ln in lines[: ei + 1] if _line_pid(ln) in family], end
def _group_keys(keys: list[str], limit: int = 40) -> str:
    groups: dict[str, list[str]] = {}
    for k in keys:
        groups.setdefault(re.sub(r"\d+", "<N>", k), []).append(k)
    items = [f"{pat} ({len(ks)})" if len(ks) > 1 else ks[0] for pat, ks in groups.items()]
    return "  ".join(items[:limit]) + (f"  ... {len(items)} kinds" if len(items) > limit else "")
def _callers(rootfs: Path, name: str, limit: int = 8) -> list[str]:
    out = run(["grep", "-rn", f"init.d/{name}\\b", str(rootfs / "etc")], check=False).stdout
    prefix = str(rootfs) + "/"
    return [ln.replace(prefix, "", 1) for ln in out.splitlines() if not ln.startswith(f"{prefix}etc/init.d/{name}:")][:limit]
def _how_it_ended(r) -> str:
    if r.timed_out:
        return "still running at the deadline (killed by us)"
    return f"killed by signal {r.signal}" if r.signal else f"exited with code {r.rc}"
def _kill_strays(agent, name: str, keep: set[int]) -> None:
    for p in agent.procs():
        if p.name == name and p.pid not in keep:
            agent.kill(p.pid, 9)
def _short_call(m) -> str:
    call, argstr, err = m.groups()
    if call != "socket" and argstr.count(",") >= 2:
        level, opt = (p.strip() for p in argstr.split(",")[1:3])
        argstr = f"{level}, {opt.split('/*')[0].strip()}"
    return f"{call}({argstr}) → {err}"
def _line_pid(line: str) -> str:
    head = line.split(None, 1)[0] if line.strip() else ""
    return head if head.isdigit() else ""
def _missing_devices(fails) -> list[str]:
    devs = set()
    for what in fails:
        call, _, rest = what.partition(" ")
        path, _, err = rest.rpartition(" → ")
        if call in ("open", "openat") and err == "ENOENT" and path.startswith("/dev/") and ".so" not in path:
            devs.add(path)
    return sorted(devs)
def cmd_doctor(args: argparse.Namespace) -> int:
    from collections import Counter
    from . import audit, inventory
    from .agent import AgentError
    from .core import core
    from .emu import Emu
    from .ui import bad, info, kv, step, warn
    project, agent = _guest(args)
    name = os.path.basename(args.target.strip("/"))
    rootfs = project.paths.rootfs
    procs = agent.procs()
    mine = [p for p in procs if p.name == name]
    seen = agent.seen.get(name)
    expected = inventory.expected_daemons(rootfs, agent)
    cmdline = (mine[0].cmdline if mine else "") or (seen.cmdline if seen else "") or _start_command(project, agent, name)
    step(f"doctor: {name}")
    kv("process", "; ".join(f"pid {p.pid} ({p.state}) {p.cmdline[:90]}" for p in mine) or "not running")
    if seen:
        kv("since boot", f"seen in {seen.polls} polls over {seen.last - seen.first:.0f}s: {seen.cmdline[:90]}")
    for u in _units(project, agent):
        if name in u.daemons:
            kv("start script", f"{u.start}    stop: {u.stop}")
    if name in project.meta.get("services_stopped", []):
        warn("disabled by yamato services stop")
    chain = inventory.chain_labels(inventory.boot_chain(procs))
    if chain:
        warn(f"boot scripts still running: {' → '.join(chain)}")
        if name not in chain:
            stuck = chain[-2] if len(chain) > 1 else chain[0]
            info(f"  {name} waits for them. look at the one that hangs: yamato doctor {stuck}")
    if (rootfs / "etc/init.d" / name).is_file():
        kv("start script", f"/etc/init.d/{name}")
        for ref in _callers(rootfs, name):
            kv("  called by", ref)
    first = cmdline.split()[0] if cmdline.split() else ""
    path = next((c for c in (first.lstrip("/"), expected.get(name, "").lstrip("/"), inventory.find_binary(rootfs, name)) if c and (rootfs / c).is_file()), "")
    is_elf = bool(path) and (rootfs / path).read_bytes()[:4] == b"\x7fELF"
    if is_elf:
        elf = core().elf_info(str(rootfs / path))
        kv("binary", f"/{path}")
        interp = elf["interp"] or ""
        if not interp:
            kv("interp", "static")
        elif (rootfs / interp.lstrip("/")).exists():
            kv("interp", interp)
        else:
            kv("interp", f"{interp}    ← not in the firmware")
        for lib in elf["needed"]:
            found = next((f"{d}/{lib}" for d in _LIB_DIRS if (rootfs / d / lib).exists()), "")
            kv("needed", lib + ("" if found else "    ← not in the firmware"))
    step("guest log lines mentioning it")
    text = agent.run(f"grep -a -i '{name}' /tmp/syslog.log /var/log/messages 2>/dev/null | tail -n {args.lines}").text
    print(text or "(none)")
    serial = [ln for ln in Emu(project).serial_tail(4 << 20).splitlines() if name in ln]
    for ln in serial[-args.lines :]:
        print("serial: " + ln)
    step("NVRAM keys it read that are unset")
    miss = agent.run(f"grep -a '^MISS ' /yamato/log/nvram.log 2>/dev/null | grep -a ' {name} ' | cut -d' ' -f4- | sort -u").text.split()
    print(_group_keys(miss) or "(no record)")
    if args.strace or not mine:
        cmdline = inventory.firmware_command(rootfs, cmdline)
        keep = {p.pid for p in mine}
        step(f"run {args.seconds:g}s untraced: {cmdline}")
        agent.run("rm -f /yamato/tmp/doctor.out /yamato/tmp/doctor.strace")
        plain = agent.run(f"cd /; {cmdline} </dev/null >/yamato/tmp/doctor.out 2>&1", timeout_ms=int(args.seconds * 1000))
        follow = not is_elf or plain.duration_ms < 500 or any(p.name == name and p.pid not in keep for p in agent.procs())
        _kill_strays(agent, name, keep)
        if mine:
            info(f"  already running (pid {' '.join(str(p.pid) for p in mine)}): this copy only shows the startup, taken ports are normal")
        kv("result", f"{_how_it_ended(plain)}, {plain.duration_ms / 1000:.1f}s")
        said = [ln for ln in agent.get("/yamato/tmp/doctor.out").decode("utf-8", "replace").splitlines() if ln.strip()]
        if said:
            info("  its last lines:")
            for ln in said[-5:]:
                print("    " + ln[:200])
        took = plain.duration_ms / 1000
        budget = args.seconds if plain.timed_out else min(120.0, max(args.seconds, (8 if follow else 10) * took + 10))
        step(f"strace (up to {budget:g}s): {cmdline}")
        if follow:
            command = f"cd /; timeout -s KILL {budget:g} strace -f --kill-on-exit -s 160 -o /yamato/tmp/doctor.strace {cmdline}"
        else:
            command = f"cd /; {cmdline} </dev/null >/yamato/tmp/doctor.out 2>&1 & ya_p=$!; exec timeout {budget:g} strace -p $ya_p -s 160 -o /yamato/tmp/doctor.strace"
        r = agent.run(command, timeout_ms=int(budget * 1000) + 8000)
        _kill_strays(agent, name, keep)
        try:
            lines = agent.get("/yamato/tmp/doctor.strace").decode("utf-8", "replace").splitlines()
        except AgentError:
            lines = []
        if not lines:
            warn("no strace output (" + (r.text.strip().splitlines() or ["silent"])[-1][:160] + ")")
            agent.save_seen()
            return 0
        fails: Counter[str] = Counter()
        for line in lines:
            m = _FAIL_LINE.match(line)
            if not m:
                continue
            call, argstr, err = m.groups()
            if call in ("waitpid", "wait4", "waitid") and err == "ECHILD":
                continue
            if call == "ioctl":
                m2 = re.match(r"\s*(\d+),\s*(0x[0-9a-f]+|\w+)", argstr)
                fails[f"fd {m2.group(1)} request {m2.group(2)} → {err}" if m2 else f"{call} → {err}"] += 1
            elif call in ("setsockopt", "getsockopt"):
                fails[_short_call(m)] += 1
            else:
                q = re.search(r'"([^"]*)"', argstr)
                fails[f"{call} {q.group(1) if q else ''} → {err}"] += 1
        own, end = _service_trace(lines, name, follow)
        kv("result", "still running at the deadline (killed by us)" if end is None else (f"exited with code {end[1]}" if end[1] else f"killed by signal {end[2]}"))
        for what, n in fails.most_common(12):
            info(f"  {what}  x{n}")
        info("  last strace lines:")
        for line in own[-10:]:
            print("    " + line[:200])
        if not mine:
            step("suggestions")
            for dev in _missing_devices(fails):
                info(f'  no device {dev} (no such hardware here): yamato patch stub {dev} "open {dev} null" "ioctl {dev} * 0"')
            if any("/lib/" in what for what in fails):
                info("  missing library: yamato patch file <guest path> --from <library on the host>")
            gap = next((m for ln in reversed(own[-30:]) if (m := _KERNEL_GAP.match(ln))), None) if end else None
            killed = (end[2] if end else "") or ("" if plain.timed_out else plain.signal)
            if gap:
                info(f"  the kernel lacks {_short_call(gap)} (a vendor kernel feature): yamato services ignore {name}")
            if killed:
                info(f"  killed by {killed}: yamato gdb {name} --start")
            elif not gap and end and end[1]:
                info(f"  exited on its own: yamato gdb {name} --start, break at exit")
                info(f"  not needed here: yamato services ignore {name}")
            if miss:
                info("  unset NVRAM keys above: yamato patch nvram <key> <value>")
    agent.save_seen()
    return 0
def cmd_repair(args: argparse.Namespace) -> int:
    from . import audit, boot, repair
    from .emu import Emu
    from .ui import info, step
    project, agent = _guest(args)
    applied = repair.run(project, agent)
    if not applied:
        info("nothing to fix")
        return 0
    if args.reboot:
        step("rebooting guest so patches take effect")
        Emu(project).stop()
        _emu, agent, _t = boot.bring_up(project, timeout=180.0)
        rep = audit.services_report(project, agent)
        audit.show_services(rep)
        audit.forward(project, agent)
        agent.save_seen()
    return 0
def cmd_reboot(args: argparse.Namespace) -> int:
    from . import boot
    from .cli import project_of
    from .ui import ok
    _emu, _agent, took = boot.reboot_firmware(project_of(args))
    ok(f"firmware rebooted in {took:.0f}s")
    return 0
def cmd_gdb(args: argparse.Namespace) -> int:
    from . import gdb
    from .cli import project_of
    from .ui import die
    argv = args.rest[1:] if args.rest[:1] == ["--"] else list(args.rest)
    if argv[:1] in (["-h"], ["--help"]):
        print("usage:\n  " + GDB_USAGE.replace("\n", "\n  "))
        return 0
    kernel, start = _pull(argv, "--kernel"), _pull(argv, "--start")
    target = argv.pop(0) if argv and not argv[0].startswith("-") else None
    if kernel:
        return gdb.kernel(project_of(args), argv)
    if not target:
        die("usage:\n  " + GDB_USAGE.replace("\n", "\n  "))
    project, agent = _guest(args)
    return gdb.run(
        project, agent, target, argv, start=start, start_command=lambda name: _start_command(project, agent, name)
    )
def _pull(argv: list[str], flag: str) -> bool:
    found = flag in argv
    argv[:] = [a for a in argv if a != flag]
    return found
