from __future__ import annotations
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from . import config
OPTIONAL_UNBLOB_DEPS = {"fsck.erofs", "partclone.restore"}
HOST_COMMANDS = (
    "qemu-system-arm",
    "qemu-system-mips",
    "qemu-system-mipsel",
    "qemu-arm-static",
    "qemu-mipsel-static",
    "qemu-mips-static",
    "qemu-img",
    "make",
    "cpio",
    "bc",
    "fakeroot",
    "mke2fs",
    "debugfs",
    "unsquashfs",
    "7z",
    "unar",
    "lzop",
    "lz4",
    "zstd",
    "simg2img",
    "gdb-multiarch",
    "socat",
    "tmux",
    "curl",
    "git",
)
TOOLBOX_FILES = (
    "bin/busybox",
    "bin/strace",
    "bin/gdbserver",
    "bin/yakick",
    "yainit",
    "yaagent",
    "yaboot.sh",
    "lib/libnvram.so",
    "lib/libyastub.so",
)
OPTIONAL_DOWNLOADS = {"sample", "optional", "guest-optional"}
CLOCK_SKEW_OK = 5.0
@dataclass
class Result:
    name: str
    ok: bool
    required: bool = True
    detail: str = ""
class Report:
    def __init__(self, verbose: bool = False):
        self.verbose = verbose
        self.results: list[Result] = []
    def section(self, title: str) -> None:
        print(f"\n{title}")
    def note(self, text: str) -> None:
        print(f"  {text}")
    def add(self, name: str, ok: bool, detail: str = "", *, required: bool = True) -> None:
        self.results.append(Result(name, ok, required, detail))
        show = (detail if self.verbose else "") if ok else f"← {detail}" if detail else ""
        print(f"  {'ok  ' if ok else 'MISS' if required else '--  '} {name.ljust(24)} {show}")
    def finish(self) -> int:
        missing = [r for r in self.results if not r.ok and r.required]
        print()
        if not missing:
            print("ok")
            return 0
        print(f"{len(missing)} required items missing:")
        for r in missing:
            print(f"  {r.name}  {r.detail}")
        return 1
def _run(cmd: list[str], env: dict | None = None, timeout: int = 30) -> tuple[int, str]:
    try:
        p = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, env=env, stdin=subprocess.DEVNULL
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)
    out = (p.stdout or p.stderr).strip().splitlines()
    return p.returncode, out[0] if out else ""
def _tool_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PATH"] = os.pathsep.join(
        [str(config.VENV_DIR / "bin"), str(config.HOME_DIR / "bin"), env.get("PATH", "")]
    )
    return env
def _unblob_missing_deps() -> list[str]:
    unblob = config.VENV_DIR / "bin" / "unblob"
    try:
        p = subprocess.run(
            [str(unblob), "--show-external-dependencies"], capture_output=True, text=True,
            timeout=120, env=_tool_env(), stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ["<check failed>"]
    missing = []
    for line in p.stdout.splitlines():
        line = re.sub(r"\x1b\[[0-9;]*m", "", line).strip()
        m = re.match(r"(\S+)\s+(✗|X|x)\s*$", line)
        if m:
            missing.append(m.group(1))
    return missing
def _clock_skew() -> float | None:
    if "microsoft" not in Path("/proc/sys/kernel/osrelease").read_text().lower():
        return None
    before = time.time()
    try:
        p = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
             "[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()"],
            capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    after = time.time()
    m = re.search(r"\d{13}", p.stdout.replace("\x00", ""))
    return float(m.group()) / 1000 - (before + after) / 2 if m else None
def _cargo() -> tuple[bool, str]:
    own = config.HOME_DIR / "cargo" / "bin" / "cargo"
    if own.is_file():
        env = {**os.environ, "RUSTUP_HOME": str(config.HOME_DIR / "rustup"), "CARGO_HOME": str(config.HOME_DIR / "cargo")}
        rc, out = _run([str(own), "--version"], env)
        return rc == 0, out or "incomplete toolchain: see rust-env.sh"
    found = shutil.which("cargo")
    return bool(found), found or "./bootstrap.sh setup"
def run_checks(verbose: bool = False) -> int:
    rep = Report(verbose)
    print("yamato env")
    print(f"  src:  {config.SRC_DIR}")
    print(f"  data: {config.HOME_DIR}")
    rep.section("system")
    rep.add("python >= 3.11", sys.version_info >= (3, 11), sys.version.split()[0])
    skew = _clock_skew()
    if skew is not None:
        rep.add(
            "wsl clock", abs(skew) <= CLOCK_SKEW_OK, f"{skew:+.1f}s vs windows",
            required=False,
        )
    rep.section("host commands")
    for name in HOST_COMMANDS:
        path = shutil.which(name)
        rep.add(name, bool(path), (path if verbose else "") if path else "apt: ./bootstrap.sh apt")
    rep.section("kernel cross compilers")
    for arch in config.ARCHS.values():
        gcc = f"{arch.kcross}gcc"
        path = shutil.which(gcc)
        rep.add(gcc, bool(path), path or "apt: ./bootstrap.sh apt")
    env = _tool_env()
    rep.section("unblob")
    unblob = config.VENV_DIR / "bin" / "unblob"
    if unblob.is_file():
        rc, out = _run([str(unblob), "--version"], env)
        rep.add("unblob", rc == 0, out or f"exit {rc}")
        missing = _unblob_missing_deps()
        needed = [m for m in missing if m not in OPTIONAL_UNBLOB_DEPS]
        optional = [m for m in missing if m in OPTIONAL_UNBLOB_DEPS]
        rep.add("unblob external deps", not needed, "missing: " + " ".join(needed) if needed else "optional missing: " + " ".join(optional) if optional else "")
    else:
        rep.add("unblob", False, "./bootstrap.sh setup")
    sq = config.HOME_DIR / "bin" / "sasquatch"
    if sq.is_file():
        rc, out = _run([str(sq), "-v"], env)
        rep.add("sasquatch", rc == 0 or bool(out), out, required=False)
    else:
        rep.add("sasquatch", False, "./bootstrap.sh setup", required=False)
    rep.section("musl toolchains (guest code)")
    for arch in config.ARCHS.values():
        cc = config.toolchain_cc(arch.name)
        if cc.is_file():
            rc, out = _run([str(cc), "--version"])
            rep.add(f"{arch.triple}-gcc", rc == 0, out)
        else:
            rep.add(f"{arch.triple}-gcc", False, "./bootstrap.sh setup")
    rep.section("debugger")
    kind, _cmd, detail = config.debugger()
    rep.add("gdb", kind != "none", detail)
    rep.add("pwndbg", kind in ("pwndbg", "gdb-multiarch+pwndbg"), detail if kind == "gdb-multiarch" else "", required=False)
    rep.section(f"downloads ({config.DOWNLOAD_DIR})")
    manifest = config.SRC_DIR / "downloads.tsv"
    present = 0
    if manifest.is_file():
        for line in manifest.read_text(encoding="utf-8").splitlines():
            if not line.strip() or line.startswith("#"):
                continue
            cols = line.split("\t")
            name = cols[0]
            if config.find_file(name):
                present += 1
            else:
                required = len(cols) < 3 or cols[2] not in OPTIONAL_DOWNLOADS
                rep.add(name, False, "see downloads.tsv", required=required)
    rep.note(f"{present} files present")
    rep.section("yamato")
    ok, detail = _cargo()
    rep.add("rust toolchain", ok, detail, required=False)
    try:
        from . import _core
        rep.add("yamato._core", True, _core.__file__ if verbose else "")
    except ImportError as e:
        rep.add("yamato._core", False, f"import failed ({e}): ./bootstrap.sh setup")
    rc, out = _run([str(config.emu_binary()), "--version"])
    rep.add("yamato-emu", rc == 0, out or f"exit {rc}")
    for arch in config.ARCHS.values():
        k = config.kernel_path(arch.name)
        rep.add(f"kernel/{arch.name}", k.is_file(), str(k) if verbose else ("" if k.is_file() else "kernels/build.sh all --smoke"))
        t = config.toolbox_path(arch.name)
        missing = [f for f in TOOLBOX_FILES if not (t / f).exists()]
        rep.add(f"toolbox/{arch.name}", not missing, "missing: " + " ".join(missing) if missing else str(t) if verbose else "")
    return rep.finish()
