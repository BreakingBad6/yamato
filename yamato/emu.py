from __future__ import annotations
import fcntl
import json
import socket
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
from . import config, image, ports
from .core import core
from .project import Project
from .ui import die, warn
from .util import atomic_write, free_port, kill_pid, pid_alive, pid_cmdline, port_in_use, tail_text
class EmuError(Exception):
    pass
def build_spec(project: Project) -> dict:
    paths = project.paths
    kernel = config.kernel_path(project.arch)
    fwd = [{"proto": "tcp", "host_port": free_port(), "guest_port": config.AGENT_PORT}]
    taken = {fwd[0]["host_port"]}
    for p in project.meta.get("ports", []) + project.meta.get("auto_ports", []):
        if port_in_use(int(p["host"]), p.get("proto", "tcp")):
            p["host"] = ports.pick_host_port(int(p["guest"]), taken | ports.reserved_elsewhere(project))
            project.save()
        rule = {"proto": p.get("proto", "tcp"), "host_port": int(p["host"]), "guest_port": int(p["guest"])}
        if p.get("guest_addr"):
            rule["guest_addr"] = p["guest_addr"]
        taken.add(rule["host_port"])
        fwd.append(rule)
    spec = json.loads(core().qemu_spec_template(project.arch))
    cmdline = [
        "root=/dev/vda",
        f"yamato.fstype={config.ROOT_FS}",
        f"yamato.port={config.AGENT_PORT}",
        "yamato.mgmt=10.0.2.15/24",
    ]
    boot = project.meta.get("boot") or {}
    if boot.get("budget"):
        cmdline.append(f"yamato.budget={int(boot['budget'])}")
    if boot.get("step"):
        cmdline.append(f"yamato.step={int(boot['step'])}")
    if boot.get("nvtrace"):
        cmdline.append(f"yamato.nvtrace={boot['nvtrace']}")
    cmdline += [str(x) for x in project.meta.get("kernel_args", [])]
    spec.update(
        kernel=str(kernel),
        initramfs=str(paths.initramfs),
        disks=[str(paths.disk)],
        share=str(image.make_share(project)),
        cmdline=cmdline,
        mem_mb=int(project.meta.get("mem_mb", 256)),
        smp=int(project.meta.get("smp", 1)),
        nics=int(project.meta.get("nics", 1)),
        hostfwd=fwd,
        gdb_port=free_port(),
        serial_socket=str(paths.state / "serial.sock"),
        serial_log=str(paths.serial_log),
        qmp_socket=str(paths.state / "qmp.sock"),
        agent_socket=str(paths.state / "agent.sock"),
        pid_file=str(paths.state / "qemu.pid"),
    )
    return spec
class Emu:
    def __init__(self, project: Project):
        self.project = project
        self.state: Path = project.paths.state
        self.state.mkdir(parents=True, exist_ok=True)
        self._proc: subprocess.Popen | None = None
        self._id = 0
    @property
    def ctl(self) -> Path:
        return self.state / "ctl.sock"
    @property
    def console_sock(self) -> Path:
        return self.state / "console.sock"
    def request(self, op: str, timeout: float = 60.0, **params) -> dict:
        self._id += 1
        req = {"id": self._id, "op": op, **params}
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect(str(self.ctl))
                s.sendall(json.dumps(req).encode() + b"\n")
                buf = bytearray()
                while not buf.endswith(b"\n"):
                    chunk = s.recv(1 << 20)
                    if not chunk:
                        raise EmuError("supervisor closed the connection (see state/emu.log)")
                    buf += chunk
        except OSError as e:
            raise EmuError(f"cannot reach supervisor at {self.ctl}: {e}") from None
        resp = json.loads(bytes(buf))
        if not resp["ok"]:
            raise EmuError(resp["error"])
        return resp.get("result") or {}
    def status(self) -> dict | None:
        try:
            return self.request("status", timeout=10)
        except (EmuError, OSError):
            return None
    def running(self) -> bool:
        st = self.status()
        return bool(st and st.get("running"))
    def start(self, wait: float = 45.0) -> dict:
        with self._my_turn():
            st = self.status()
            if st and st.get("running"):
                return st
            self._kill_stale()
            spec = build_spec(self.project)
            spec_path = self.state / "spec.json"
            atomic_write(spec_path, json.dumps(spec, indent=1, ensure_ascii=False))
            emu = config.emu_binary()
            with open(self.state / "emu.log", "ab") as log:
                self._proc = subprocess.Popen(
                    [str(emu), "run", "--spec", str(spec_path)],
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                    close_fds=True,
                )
            deadline = time.time() + wait
            while time.time() < deadline:
                st = self.status()
                if st and st.get("running"):
                    return st
                if self._proc.poll() is not None:
                    break
                time.sleep(0.1)
        die(
            "supervisor failed to start. its output and qemu's: \n"
            + _indent(tail_text(self.state / "emu.log", 2500))
            + _indent(tail_text(self.state / "qemu.log", 1500))
        )
    @contextmanager
    def _my_turn(self, wait: float = 60.0):
        end = time.time() + wait
        lock = open(self.state / "start.lock", "a")
        try:
            while True:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if time.time() > end:
                        raise EmuError(f"another yamato is starting this guest, gave up after {wait:g}s") from None
                    time.sleep(0.1)
            yield
        finally:
            lock.close()
    def stop(self) -> None:
        if self.running():
            try:
                self.request(
                    "agent", timeout=7, line=core().agent_encode("RUN", [b"3000", b"sync", b"/", b""]), timeout_ms=5000, fallback=False
                )
            except (EmuError, OSError):
                pass
        try:
            self.request("stop", timeout=10)
        except (EmuError, OSError):
            pass
        for _ in range(100):
            if self.status() is None:
                break
            time.sleep(0.1)
        self._kill_stale()
    def _kill_stale(self) -> None:
        for name in ("emu.pid", "qemu.pid"):
            f = self.state / name
            if not f.exists():
                continue
            pid = int(f.read_text().split()[0])
            line = pid_cmdline(pid)
            if pid_alive(pid) and (str(self.project.paths.images) in line or str(self.state) in line):
                warn(f"killing leftover process {pid}")
                kill_pid(pid, 15)
                for _ in range(30):
                    if not pid_alive(pid):
                        break
                    time.sleep(0.1)
                kill_pid(pid, 9)
            f.unlink(missing_ok=True)
    def serial_tail(self, nbytes: int = 8192) -> str:
        return self.request("serial", tail=nbytes).get("data", "")
    def serial_wait(self, pattern: str, timeout_ms: int) -> bool:
        try:
            return bool(self.request("serial_wait", timeout=timeout_ms / 1000 + 10, pattern=pattern, timeout_ms=timeout_ms).get("found"))
        except EmuError:
            return False
    def hmp(self, cmd: str) -> str:
        return self.request("hmp", timeout=60, cmd=cmd).get("output", "")
def _indent(text: str) -> str:
    return "".join("  " + line + "\n" for line in text.splitlines()[-30:])
