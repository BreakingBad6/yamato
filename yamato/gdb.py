from __future__ import annotations
import json
import os
import subprocess
import time
from pathlib import Path
from . import config, core, inventory, ports
from .project import Project
from .ui import die, info, step
from .util import free_port
GDB_PORT = config.AGENT_PORT + 1
def debugger() -> str:
    kind, prefix, why = config.debugger()
    if kind == "none":
        die(f"no debugger for MIPS/ARM: {why}. install the official pwndbg")
    return prefix[0]
def debug_root(project: Project):
    root, mirror = project.paths.rootfs, project.dir / "debug"
    sections = {e["path"]: e["sections"] for e in core.core().scan_elfs(str(root))}
    for dirpath, dirs, files in os.walk(root):
        out = mirror / Path(dirpath).relative_to(root)
        out.mkdir(parents=True, exist_ok=True)
        for name in files + [d for d in dirs if (Path(dirpath) / d).is_symlink()]:
            src, dst = Path(dirpath) / name, out / name
            key = str(dst.relative_to(mirror))
            if src.is_symlink():
                if not dst.is_symlink():
                    dst.unlink(missing_ok=True)
                    target = os.readlink(src)
                    dst.symlink_to(mirror / os.path.normpath(target).lstrip("/") if os.path.isabs(target) else target)
            elif key in sections:
                if sections[key]:
                    if not dst.is_symlink():
                        dst.unlink(missing_ok=True)
                        dst.symlink_to(src)
                elif dst.is_symlink() or not dst.exists() or dst.stat().st_mtime < src.stat().st_mtime:
                    dst.unlink(missing_ok=True)
                    core.core().elf_fix_sections(str(src), str(dst))
    if not all(sections.values()):
        info(f"firmware is sstripped: gdb reads section-fixed copies in {mirror}, dynamic symbols only")
    return mirror
def find_process(agent, want: str):
    procs = agent.procs()
    if want.isdigit():
        mine = [p for p in procs if p.pid == int(want)]
    else:
        mine = [p for p in procs if p.name == want] or [p for p in procs if p.name.startswith(want)]
    if not mine:
        die(f"no process '{want}' in the guest (use --start to run it)")
    if len(mine) > 1:
        info(f"{len(mine)} '{want}' processes: using the lowest pid")
    return min(mine, key=lambda p: p.pid)
def stop_gdbserver(agent) -> None:
    agent.run("pkill -9 gdbserver", timeout_ms=5000)
GDB_LOG = "/yamato/tmp/gdbserver.log"
def start_gdbserver(agent, args: str) -> None:
    stop_gdbserver(agent)
    agent.run(f"cd /; gdbserver {args} </dev/null >{GDB_LOG} 2>&1 &", timeout_ms=10000)
    log = ""
    deadline = time.time() + 15
    while time.time() < deadline:
        log = agent.run(f"cat {GDB_LOG} 2>/dev/null", timeout_ms=4000).text
        if "Listening on port" in log:
            return
        if "Exiting" in log:
            break
        time.sleep(0.25)
    die(f"gdbserver did not start in the guest: {log.strip() or 'no output'}")
def run_gdb(cmd: list[str]) -> int:
    p = subprocess.Popen(cmd)
    while True:
        try:
            return p.wait()
        except KeyboardInterrupt:
            pass
def run(project: Project, agent, target: str, gdb_args: list[str], *, start=False, start_command=None) -> int:
    pwndbg = debugger()
    rootfs = debug_root(project)
    if start:
        parts = (target if "/" in target else start_command(target)).split(maxsplit=1)
        exe = parts[0]
        if "/" not in exe:
            exe = "/" + (inventory.find_binary(project.paths.rootfs, exe) or exe)
        cmdline = exe + (f" {parts[1]}" if len(parts) > 1 else "")
        for p in [p for p in agent.procs() if p.name == os.path.basename(exe)]:
            agent.kill(p.pid, 15)
        time.sleep(0.5)
        step(f"starting under gdbserver: {cmdline}")
        start_gdbserver(agent, f"0.0.0.0:{GDB_PORT} {cmdline}")
    else:
        p = find_process(agent, target)
        exe = agent.run(f"readlink /proc/{p.pid}/exe", timeout_ms=5000).text.strip()
        step(f"attaching to {p.name} (pid {p.pid})")
        start_gdbserver(agent, f"--attach 0.0.0.0:{GDB_PORT} {p.pid}")
    host_port = free_port()
    guest_addr = ports.service_addr(ports.guest_addrs(agent), "0.0.0.0")
    agent.emu.request("hostfwd_add", proto="tcp", host_port=host_port, guest_port=GDB_PORT, guest_addr=guest_addr)
    unwinder = Path(__file__).with_name("gdb_unwind.py")
    cmd = [pwndbg, "-q", str(rootfs / exe.lstrip("/"))]
    cmd += ["-ex", f"set sysroot {rootfs}", "-ex", f"set solib-search-path {config.toolbox_path(project.arch) / 'lib'}"]
    cmd += ["-ex", f"python exec(open({str(unwinder)!r}).read())", "-ex", "set breakpoint pending on"]
    if start:
        detach = Path(__file__).with_name("gdb_detach.py")
        cmd += ["-ex", f"python exec(open({str(detach)!r}).read())"]
    cmd += ["-ex", f"target remote 127.0.0.1:{host_port}", *gdb_args]
    info(f"127.0.0.1:{host_port} -> {guest_addr}:{GDB_PORT}")
    try:
        return run_gdb(cmd)
    finally:
        agent.emu.request("hostfwd_remove", proto="tcp", host_port=host_port)
        stop_gdbserver(agent)
def kernel(project: Project, gdb_args: list[str]) -> int:
    from .emu import Emu
    emu = Emu(project)
    if not emu.running():
        die("guest not running: yamato run first")
    port = json.loads((emu.state / "spec.json").read_text())["gdb_port"]
    vmlinux = config.kernel_path(project.arch).with_name("vmlinux")
    info("guest is stopped while gdb is attached")
    return run_gdb([debugger(), "-q", str(vmlinux), "-ex", f"target remote 127.0.0.1:{port}", *gdb_args])
