from __future__ import annotations
import json
import os
import time
from dataclasses import dataclass
from .core import core
from .emu import Emu, EmuError
class AgentError(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code
        self.message = message
@dataclass
class ExecResult:
    rc: int
    out: bytes
    timed_out: bool
    duration_ms: int
    signal: str
    via: str
    @property
    def text(self) -> str:
        return self.out.decode("utf-8", "replace")
    @property
    def ok(self) -> bool:
        return self.rc == 0 and not self.timed_out
@dataclass
class Proc:
    pid: int
    ppid: int
    state: str
    cmdline: str
    @property
    def name(self) -> str:
        first = self.cmdline.split()[0] if self.cmdline.strip() else ""
        return os.path.basename(first)
@dataclass
class Seen:
    name: str
    cmdline: str
    first: float
    last: float
    polls: int = 0
    boot: str = ""
@dataclass
class Port:
    proto: str
    addr: str
    port: int
@dataclass
class FileEntry:
    kind: str
    mode: int
    size: int
    name: str
class Agent:
    def __init__(self, emu: Emu):
        self.emu = emu
        self.seen: dict[str, Seen] = self._load_seen()
        self._boot: str | None = None
    def _load_seen(self) -> dict[str, Seen]:
        try:
            return {v["name"]: Seen(**v) for v in json.loads((self.emu.state / "seen.json").read_text())}
        except (OSError, ValueError):
            return {}
    def save_seen(self) -> None:
        (self.emu.state / "seen.json").write_text(json.dumps([vars(s) for s in self.seen.values()]))
    def _call(
        self, op: str, args: tuple | list = (), timeout_ms: int = 30000, fallback: bool = True, via: str = "auto"
    ) -> tuple[bytes, dict]:
        raw = [a if isinstance(a, bytes) else str(a).encode() for a in args]
        line = core().agent_encode(op, raw)
        res = self.emu.request(
            "agent", timeout=timeout_ms / 1000 + 20, line=line, timeout_ms=timeout_ms, fallback=fallback, via=via
        )
        r = core().agent_decode(res["line"])
        if not r["ok"]:
            raise AgentError(r["code"], r["message"])
        meta = core().agent_parse_meta(r["meta"])
        meta["via"] = res.get("via", "?")
        return r["data"], meta
    def ping(self, timeout_ms: int = 4000, fallback: bool = True) -> dict | None:
        try:
            return self._call("PING", (), timeout_ms, fallback=fallback)[1]
        except (AgentError, EmuError):
            return None
    def run(self, cmd: str, cwd: str = "/", env: dict[str, str] | None = None, timeout_ms: int = 30000, via: str = "auto") -> ExecResult:
        envs = "\n".join(f"{k}={v}" for k, v in (env or {}).items())
        data, meta = self._call("RUN", [max(1, int(timeout_ms)), cmd, cwd or "/", envs], timeout_ms + 5000, via=via)
        return ExecResult(
            rc=int(meta.get("rc", -1)),
            out=data,
            timed_out=meta.get("timed_out") == "1",
            duration_ms=int(meta.get("duration_ms", 0)),
            signal=meta.get("signal", ""),
            via=meta.get("via", ""),
        )
    def put(self, path: str, data: bytes, mode: int = 0o755, uid: int | None = None, gid: int | None = None) -> None:
        args = [path, f"{mode:o}", data]
        if uid is not None or gid is not None:
            args += [uid or 0, gid or 0]
        self._call("PUT", args, max(30000, len(data) // 10000))
    def get(self, path: str) -> bytes:
        return self._call("GET", [path], 60000)[0]
    def ls(self, path: str) -> list[FileEntry]:
        out = []
        for line in self._call("LS", [path])[0].decode("utf-8", "replace").splitlines():
            parts = line.split(None, 3)
            if len(parts) == 4:
                out.append(FileEntry(parts[0], int(parts[1], 8), int(parts[2]), parts[3]))
        return out
    def stat(self, path: str) -> dict:
        return self._call("STAT", [path])[1]
    def exists(self, path: str) -> bool:
        try:
            self.stat(path)
            return True
        except AgentError:
            return False
    def mkdir(self, path: str, mode: int = 0o755) -> None:
        self._call("MKDIR", [path, f"{mode:o}"])
    def procs(self) -> list[Proc]:
        out = []
        for line in self._call("PROC")[0].decode("utf-8", "replace").splitlines():
            parts = line.split(None, 3)
            if len(parts) >= 3 and parts[0].isdigit() and parts[1].lstrip("-").isdigit():
                out.append(Proc(int(parts[0]), int(parts[1]), parts[2], parts[3] if len(parts) > 3 else ""))
        now, boot = time.time(), self.boot_id()
        self.boot = boot
        for p in out:
            if p.name:
                s = self.seen.setdefault(p.name, Seen(p.name, p.cmdline, now, now, boot=boot))
                s.last, s.polls = now, s.polls + 1
        return out
    def boot_id(self) -> str:
        return self.run("cut -d' ' -f22 /proc/1/stat", timeout_ms=4000).text.strip()
    @property
    def boot(self) -> str:
        if self._boot is None:
            self._boot = self.boot_id()
        return self._boot
    @boot.setter
    def boot(self, value: str) -> None:
        self._boot = value
    def ports(self) -> list[Port]:
        out = []
        for line in self._call("PORTS")[0].decode("utf-8", "replace").splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[0] in ("tcp", "tcp6", "udp", "udp6"):
                addr, _, port = parts[1].rpartition(":")
                out.append(Port(parts[0], addr.strip("[]"), int(port)))
        return out
    def unix_sockets(self) -> list[str]:
        return [ln for ln in self._call("PORTS")[0].decode("utf-8", "replace").splitlines() if ln.startswith("unix ")]
    def nvget(self, key: str) -> bytes | None:
        try:
            return self._call("NVGET", [key])[0]
        except AgentError as e:
            if e.code == 404:
                return None
            raise
    def nvset(self, key: str, value: bytes | str) -> None:
        self._call("NVSET", [key, value if isinstance(value, bytes) else value.encode()])
    def nvdel(self, key: str) -> None:
        self._call("NVDEL", [key])
    def nvls(self) -> list[str]:
        return self.nvall().keys()
    def nvall(self) -> dict[str, bytes]:
        out = {}
        for line in self._call("NVALL")[0].split(b"\n"):
            if line:
                key, _, value = line.partition(b"=")
                out[key.decode("utf-8", "replace")] = value
        return out
    def reboot(self) -> None:
        self._call("REBOOT")
    def kill(self, pid: int, sig: int = 15) -> None:
        self._call("KILL", [pid, sig])
