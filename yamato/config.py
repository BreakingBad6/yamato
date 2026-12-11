from __future__ import annotations
import os
import shutil
from dataclasses import dataclass
from pathlib import Path
SRC_DIR = Path(__file__).resolve().parent.parent
HOME_DIR = Path(os.environ.get("YAMATO_HOME") or Path.home() / "yamato-data").expanduser()
DOWNLOAD_DIR = Path(
    os.environ.get("YAMATO_DOWNLOAD_DIR") or SRC_DIR / "downloads"
).expanduser()
VENV_DIR = HOME_DIR / "venv"
TOOLCHAIN_DIR = HOME_DIR / "toolchains"
KERNEL_DIR = HOME_DIR / "kernels"
TOOLBOX_DIR = HOME_DIR / "toolbox"
SRC_CACHE_DIR = HOME_DIR / "src"
BUILD_DIR = HOME_DIR / "build"
CACHE_DIR = HOME_DIR / "cache"
PROJECTS_DIR = HOME_DIR / "projects"
FIRMWARE_DIR = HOME_DIR / "firmware"
GUEST_ROOT = "/yamato"
AGENT_PORT = 31350
ROOT_FS = "ext4"
MGMT_IP = "10.0.2.15"
@dataclass(frozen=True)
class Arch:
    name: str
    triple: str
    karch: str
    kcross: str
    qemu: str
    qemu_user: str
    machine: str
    console: str
    kernel: str
    virtio_9p: str
ARCHS: dict[str, Arch] = {
    "mipsel": Arch(
        "mipsel", "mipsel-linux-musl", "mips", "mipsel-linux-gnu-",
        "qemu-system-mipsel", "qemu-mipsel-static", "malta", "ttyS0",
        "vmlinux", "virtio-9p-pci",
    ),
    "mipseb": Arch(
        "mipseb", "mips-linux-musl", "mips", "mips-linux-gnu-",
        "qemu-system-mips", "qemu-mips-static", "malta", "ttyS0",
        "vmlinux", "virtio-9p-pci",
    ),
    "armel": Arch(
        "armel", "arm-linux-musleabi", "arm", "arm-linux-gnueabi-",
        "qemu-system-arm", "qemu-arm-static", "virt", "ttyAMA0",
        "zImage", "virtio-9p-device",
    ),
}
def toolchain_cc(arch: str) -> Path:
    return TOOLCHAIN_DIR / ARCHS[arch].triple / "bin" / f"{ARCHS[arch].triple}-gcc"
def toolchain_dir(arch: str) -> Path:
    return TOOLCHAIN_DIR / ARCHS[arch].triple
def kernel_path(arch: str) -> Path:
    return KERNEL_DIR / arch / ARCHS[arch].kernel
def toolbox_path(arch: str) -> Path:
    return TOOLBOX_DIR / arch
def find_file(name: str) -> Path | None:
    for d in (DOWNLOAD_DIR, CACHE_DIR):
        p = d / name
        if p.is_file():
            return p
    return None
def which_all(*names: str) -> dict[str, str | None]:
    return {n: shutil.which(n) for n in names}
def emu_binary() -> Path:
    return HOME_DIR / "bin" / "yamato-emu"
def debugger() -> tuple[str, list[str], str]:
    import subprocess
    pwndbg = shutil.which("pwndbg")
    if pwndbg:
        try:
            r = subprocess.run(
                [pwndbg, "-nx", "--batch", "-ex", "set architecture mips:isa32r2"],
                capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
            )
            multi = r.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            multi = False
        if multi:
            return "pwndbg", [pwndbg], pwndbg
        return "none", [], f"{pwndbg} is single-arch, cannot debug MIPS/ARM"
    gm = shutil.which("gdb-multiarch")
    if not gm:
        return "none", [], "no gdb-multiarch"
    try:
        r = subprocess.run(
            [gm, "--batch", "-ex", "pi import pwndbg"],
            capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.TimeoutExpired):
        r = None
    if r is not None and r.returncode == 0:
        return "gdb-multiarch+pwndbg", [gm], f"{gm} (pwndbg from your ~/.gdbinit)"
    return "gdb-multiarch", [gm], f"{gm} (no pwndbg)"
