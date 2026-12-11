from __future__ import annotations
import os
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path
class CommandError(Exception):
    def __init__(self, msg: str, cmd: list[str] | None = None, rc: int | None = None, out: str = ""):
        super().__init__(msg)
        self.cmd = cmd
        self.rc = rc
        self.out = out
def run(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    check: bool = True,
    timeout: float | None = None,
    stdin: str | None = None,
) -> subprocess.CompletedProcess:
    try:
        p = subprocess.run(
            cmd, cwd=cwd, env=env, input=stdin, capture_output=True, text=True, errors="replace", timeout=timeout
        )
    except FileNotFoundError:
        raise CommandError(f"command not found: {cmd[0]}", cmd) from None
    except subprocess.TimeoutExpired:
        raise CommandError(f"timed out after {timeout}s: {_fmt(cmd)}", cmd) from None
    p.stdout = (p.stdout or "") + (p.stderr or "")
    if check and p.returncode != 0:
        tail = p.stdout.strip()[-2000:]
        raise CommandError(f"exit {p.returncode}: {_fmt(cmd)}" + (f"\n{tail}" if tail else ""), cmd, p.returncode, p.stdout)
    return p
def _fmt(cmd: list[str]) -> str:
    return " ".join(str(c) for c in cmd)
def has_cmd(name: str) -> bool:
    return shutil.which(name) is not None
def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
def port_in_use(port: int, proto: str = "tcp") -> bool:
    kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
    try:
        with socket.socket(socket.AF_INET, kind) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.1", port))
    except OSError:
        return True
    return False
def slugify(name: str, fallback: str = "firmware") -> str:
    s = re.sub(r"[^a-zA-Z0-9]+", "-", name).strip("-").lower()
    return s[:48].rstrip("-") or fallback
def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S")
def human(n: int) -> str:
    value = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
def pid_cmdline(pid: int) -> str:
    try:
        return Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace").strip()
    except OSError:
        return ""
def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    return Path(f"/proc/{pid}").exists()
def kill_pid(pid: int, sig: int = 15) -> bool:
    try:
        os.kill(pid, sig)
    except OSError:
        return False
    return True
def atomic_write(path: Path, data: str | bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = "wb" if isinstance(data, bytes) else "w"
    tmp = path.with_name(f".{path.name}.tmp")
    with open(tmp, mode) as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
def tree_stats(root: Path) -> tuple[int, int, float]:
    files = 0
    total = 0
    newest = 0.0
    for dirpath, _dirs, names in os.walk(root):
        for name in names:
            try:
                st = os.lstat(os.path.join(dirpath, name))
            except OSError:
                continue
            files += 1
            if os.path.stat.S_ISREG(st.st_mode):
                total += st.st_size
            newest = max(newest, st.st_mtime)
    return files, total, newest
def tail_text(path: Path, nbytes: int = 4000) -> str:
    try:
        with open(path, "rb") as f:
            size = f.seek(0, os.SEEK_END)
            f.seek(max(0, size - nbytes))
            return f.read().decode("utf-8", "replace")
    except OSError:
        return ""
