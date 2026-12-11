from __future__ import annotations
import argparse
import json
import sys
import time
from pathlib import Path
from . import __version__, config
from .agent import AgentError
from .emu import EmuError
from .util import CommandError
PROJECT_HELP = "project to act on (default: the one this directory belongs to, or the most recently used)"
ARCH_NAMES = sorted(config.ARCHS)
def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-p", "--project", default=argparse.SUPPRESS, metavar="NAME", help=PROJECT_HELP)
    p = argparse.ArgumentParser(
        prog="yamato",
        description="yamato: firmware emulation workbench",
        epilog="a project may be named by its first letters. -p goes before the subcommand: yamato -p dir868 exec ps",
        parents=[common],
    )
    p.add_argument("-V", "--version", action="version", version=f"yamato {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="<command>")
    def add(
        name: str, help_text: str, *, aliases: tuple[str, ...] = (), description: str | None = None
    ) -> argparse.ArgumentParser:
        kwargs: dict = {"help": help_text, "description": description or help_text, "parents": [common]}
        if aliases:
            kwargs["aliases"] = list(aliases)
        sp = sub.add_parser(name, **kwargs)
        return sp
    sp = add("env", "check the environment")
    sp.add_argument("--verbose", action="store_true", help="also show the output of each check")
    sp.set_defaults(func=cmd_env)
    sp = add("import", "unpack a firmware image into a project (no boot)")
    sp.add_argument("firmware", help="firmware file (.bin / .img / .zip ...)")
    sp.add_argument("--name", help="project name (default: from the file name)")
    sp.add_argument("--arch", choices=ARCH_NAMES, help="override the architecture")
    sp.add_argument("--force", action="store_true", help="redo an existing project of the same name")
    sp.set_defaults(func=cmd_import)
    sp = add("run", "run: import if needed, build image, boot, audit services")
    sp.add_argument("target", nargs="?", help="firmware file or existing project (default: the most recent one)")
    sp.add_argument("--name", help="project name (default: from the file name)")
    sp.add_argument("--arch", choices=ARCH_NAMES, help="override the architecture")
    sp.add_argument("--force", action="store_true", help="re-import even if the project exists")
    sp.add_argument("--rebuild", action="store_true", help="rebuild the disk image even if the rootfs is unchanged")
    sp.add_argument("--fresh", action="store_true", help="drop earlier guest writes, boot the clean firmware")
    sp.add_argument("--no-audit", action="store_true", help="boot only, do not audit services")
    sp.add_argument("--timeout", type=float, default=120.0, help="seconds to wait for the guest (default 120)")
    sp.add_argument("--mem", type=int, help="guest memory in MB")
    sp.add_argument(
        "--smp",
        type=int,
        metavar="CPUS",
        help="guest CPUs (default 1). only armel benefits (2 boots faster); mipsel is the same, mipseb does not boot with 2",
    )
    sp.add_argument(
        "--nvtrace",
        metavar="KEYS",
        help="log NVRAM writes to /yamato/log/nvram.log in the guest: 1 for all keys, or a comma-separated list; off disables",
    )
    sp.set_defaults(func=cmd_run)
    sp = add("list", "list projects and their state", aliases=("ls",))
    sp.set_defaults(func=cmd_list)
    sp = add("info", "project summary: arch, state, port forwards, patches")
    sp.set_defaults(func=cmd_info)
    sp = add("stop", "stop the guest")
    sp.set_defaults(func=cmd_stop)
    sp = add("reset", "drop guest writes and snapshots, back to the clean firmware (boots again by default)")
    sp.add_argument("--no-start", action="store_true", help="reset only, do not boot")
    sp.set_defaults(func=cmd_reset)
    sp = add("snapshot", "snapshots (stored in the disk image, dropped by reset): snapshot save|load|del NAME | list")
    sp.add_argument("action", nargs="?", default="list", choices=("save", "load", "list", "del"))
    sp.add_argument("name", nargs="?")
    sp.set_defaults(func=cmd_snapshot)
    from . import cli_guest, cli_services
    cli_guest.register(add)
    cli_services.register(add)
    return p
def project_of(args: argparse.Namespace):
    from .project import Project
    return Project.resolve(getattr(args, "project", None))
def cmd_env(args: argparse.Namespace) -> int:
    from .envcheck import run_checks
    return run_checks(verbose=args.verbose)
def cmd_import(args: argparse.Namespace) -> int:
    from . import boot
    boot.prepare(Path(args.firmware).expanduser(), name=args.name, force=args.force, arch=args.arch)
    return 0
def cmd_run(args: argparse.Namespace) -> int:
    from . import audit, boot, image
    from .emu import Emu
    from .ledger import sync_share
    target = args.target
    firmware = Path(target).expanduser() if target else None
    if firmware is not None and firmware.is_file():
        project = boot.prepare(firmware, name=args.name, force=args.force, arch=args.arch)
    else:
        project = project_of(args) if target is None else _lookup(target)
        if args.arch:
            project.meta["arch"] = args.arch
            project.save()
        emu = Emu(project)
        if (args.mem or args.smp or args.rebuild) and emu.running():
            emu.stop()
        image.build(project, force=args.rebuild)
    if args.mem:
        project.meta["mem_mb"] = args.mem
        project.save()
    if args.smp:
        project.meta["smp"] = args.smp
        project.save()
    if args.nvtrace:
        boot_opts = project.meta.setdefault("boot", {})
        if args.nvtrace.lower() == "off":
            boot_opts.pop("nvtrace", None)
        else:
            boot_opts["nvtrace"] = args.nvtrace
        project.save()
    emu = Emu(project)
    if args.fresh:
        if emu.running():
            emu.stop()
        image.reset_overlay(project)
    if not emu.running():
        sync_share(project)
    emu, agent, _took = boot.bring_up(project, timeout=args.timeout)
    if not args.no_audit:
        audit.run(project, agent, fix=True)
    return 0
def _lookup(name: str):
    from .project import Project
    from .ui import die
    p = Path(name).expanduser()
    if (p / "project.yaml").is_file():
        return Project.load(p)
    for cand in Project.all():
        if cand.name.startswith(name) or cand.name == name.lower():
            return cand
    die(f"no project or firmware file named '{name}' (yamato list)")
def cmd_list(args: argparse.Namespace) -> int:
    from .emu import Emu
    from .project import Project
    from .ui import table
    projects = Project.all()
    if not projects:
        print("no projects yet: yamato run <firmware>")
        return 0
    rows = []
    for p in projects:
        st = Emu(p).status()
        live = bool(st and st.get("running"))
        fwd = [r["rule"].split(" ", 1)[1] for r in (st or {}).get("hostfwd", []) if r.get("guest_port") != config.AGENT_PORT]
        rows.append([p.name, p.arch, p.meta.get("init_style", "?"), "running" if live else "stopped", len(p.patches()), "  ".join(fwd) or "-"])
    table(rows, ["project", "arch", "init", "state", "patches", "forwards"])
    return 0
def cmd_info(args: argparse.Namespace) -> int:
    from .emu import Emu
    from .ui import kv
    project = project_of(args)
    detail = project.meta.get("arch_detail") or {}
    kv("project", project.name)
    kv("firmware", project.meta.get("firmware", "?"))
    kv("arch", f"{project.arch} ({detail.get('desc', '?')}, {detail.get('libc', '?')}, float ABI {detail.get('float_abi', '?')})")
    kv("init", project.meta.get("init_style", "?"))
    kv("dir", project.dir)
    st = Emu(project).status()
    if st and st.get("running"):
        kv("state", f"running (qemu pid {st.get('qemu_pid')}, up {st.get('uptime_secs')}s)")
        kv("agent", st.get("agent_via") or "unused")
    else:
        kv("state", "stopped")
    rules = [r for r in (st or {}).get("hostfwd", []) if r.get("guest_port") != config.AGENT_PORT]
    if rules:
        for r in rules:
            kv("forward", r["rule"])
    else:
        kv("forward", "none (yamato port add 8080:80)")
    kv("patches", f"{len(project.patches())} (yamato patches)")
    return 0
def cmd_stop(args: argparse.Namespace) -> int:
    from .emu import Emu
    from .ui import info
    emu = Emu(project_of(args))
    if not emu.running():
        info("not running")
        return 0
    emu.stop()
    info("stopped")
    return 0
def cmd_reset(args: argparse.Namespace) -> int:
    from . import boot, image
    from .emu import Emu
    from .ui import info
    project = project_of(args)
    emu = Emu(project)
    if emu.running():
        emu.stop()
    image.reset_overlay(project)
    info("guest writes and snapshots dropped")
    if not args.no_start:
        boot.bring_up(project, timeout=120.0)
    return 0
def cmd_snapshot(args: argparse.Namespace) -> int:
    from . import audit, boot
    from .agent import Agent, Seen
    from .emu import Emu, EmuError
    from .ui import die, ok, step, warn
    from .util import run
    project = project_of(args)
    emu = Emu(project)
    live = emu.running()
    if not live and args.action in ("save", "load"):
        die("save and load need a running guest (list and del do not)")
    if args.action != "list" and not args.name:
        die(f"snapshot {args.action} needs a name")
    seen_file = emu.state / f"seen@{args.name or ''}.json"
    try:
        if args.action == "list":
            text = (
                emu.request("snapshot_list").get("snapshots", "")
                if live
                else run(["qemu-img", "snapshot", "-l", str(project.paths.disk)]).stdout
            )
            print(text.strip() or "no snapshots")
            return 0
        if args.action == "del":
            if live:
                emu.request("snapshot_del", timeout=120, name=args.name)
            else:
                run(["qemu-img", "snapshot", "-d", args.name, str(project.paths.disk)])
            seen_file.unlink(missing_ok=True)
            ok(f"snapshot {args.name} deleted")
            return 0
        if args.action == "save":
            emu.request("snapshot_save", timeout=400, name=args.name)
            seen_now = emu.state / "seen.json"
            if seen_now.exists():
                seen_file.write_bytes(seen_now.read_bytes())
            ok(f"snapshot {args.name} saved")
            return 0
        step(f"restoring snapshot {args.name}")
        res = emu.request("snapshot_load", timeout=400, name=args.name)
        if res.get("warning"):
            warn(res["warning"])
        _emu, agent, _t = boot.bring_up(project, timeout=60.0, wait_boot_done=False)
        if seen_file.exists():
            agent.seen = {v["name"]: Seen(**v) for v in json.loads(seen_file.read_text())}
        agent.run(f"date -u -s '{time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())}'")
        agent.save_seen()
        ok(f"snapshot {args.name} restored")
        audit.show_services(audit.services_report(project, agent))
        audit.forward(project, agent)
        return 0
    except EmuError as e:
        die(f"snapshot {args.action} failed: {e}")
    return 0
def _shield_gdb_args(argv: list[str]) -> None:
    i = 0
    while i < len(argv) and argv[i] in ("-p", "--project"):
        i += 2
    if i < len(argv) and argv[i] == "gdb":
        head, rest = argv[:i], argv[i + 1 :]
        while len(rest) >= 2 and rest[0] in ("-p", "--project"):
            head += rest[:2]
            del rest[:2]
        if rest[:1] != ["--"]:
            rest.insert(0, "--")
        argv[:] = head + ["gdb"] + rest
def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    _shield_gdb_args(argv)
    args = build_parser().parse_args(argv)
    try:
        rc = args.func(args)
    except (EmuError, AgentError, CommandError) as e:
        from .ui import die
        die(str(e))
    return 0 if rc is None else rc
if __name__ == "__main__":
    sys.exit(main())
