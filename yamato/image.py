from __future__ import annotations
import gzip
import os
from pathlib import Path
from . import config, ledger
from .core import core
from .project import Project
from .ui import ok, step, warn
from .util import atomic_write, human, run, tree_stats
STAMP = ".rootfs.stamp"
def build(project: Project, force: bool = False) -> None:
    paths = project.paths
    paths.images.mkdir(exist_ok=True)
    files, total, newest = tree_stats(paths.rootfs)
    want = f"fs={config.ROOT_FS} files={files} bytes={total} mtime={newest:.0f}"
    stamp = paths.images / STAMP
    rebuilt = force or not paths.base.exists() or not stamp.exists() or stamp.read_text() != want
    if rebuilt:
        step(f"building disk image ({files} files, {human(total)})")
        make_fs(paths.rootfs, paths.base, total)
        atomic_write(stamp, want)
        (paths.images / "rootfs.ext2").unlink(missing_ok=True)
    else:
        ok("disk image up to date")
    if rebuilt or not paths.disk.exists():
        if paths.disk.exists():
            warn("rootfs changed: overlay rebuilt, guest writes and snapshots dropped")
        paths.disk.unlink(missing_ok=True)
        run(["qemu-img", "create", "-q", "-f", "qcow2", "-b", str(paths.base), "-F", "raw", str(paths.disk)])
    toolbox = config.toolbox_path(project.arch)
    if force or not paths.initramfs.exists() or _newer(toolbox, paths.initramfs):
        step(f"building initramfs ({project.arch} toolbox)")
        make_initramfs(toolbox, paths.initramfs)
    ledger.sync_share(project)
def reset_overlay(project: Project) -> None:
    paths = project.paths
    paths.disk.unlink(missing_ok=True)
    run(["qemu-img", "create", "-q", "-f", "qcow2", "-b", str(paths.base), "-F", "raw", str(paths.disk)])
def make_share(project: Project) -> Path:
    paths = project.paths
    ledger.sync_share(project)
    used = sum(f.lstat().st_size for f in paths.share.rglob("*") if f.is_file())
    make_ext2(paths.share, paths.share_img, used)
    return paths.share_img
def make_fs(rootfs: Path, out: Path, used: int) -> None:
    size_mb = max(32, int(used * 1.3 / (1 << 20)) + 32)
    size_mb = (size_mb + 3) // 4 * 4
    tmp = out.with_name(out.name + ".tmp")
    tmp.unlink(missing_ok=True)
    script = 'chown -hR 0:0 "$1" && exec mke2fs -q -F -t ext4 -J size=8 -b 4096 -I 256 -d "$1" "$2" "$3"'
    run(["fakeroot", "sh", "-c", script, "yamato", str(rootfs), str(tmp), f"{size_mb}M"])
    os.replace(tmp, out)
def make_ext2(rootfs: Path, out: Path, used: int) -> None:
    size_mb = max(32, int(used * 1.3 / (1 << 20)) + 16)
    size_mb = (size_mb + 3) // 4 * 4
    tmp = out.with_name(out.name + ".tmp")
    tmp.unlink(missing_ok=True)
    script = 'chown -hR 0:0 "$1" && exec mke2fs -q -F -b 4096 -I 256 -d "$1" "$2" "$3"'
    run(["fakeroot", "sh", "-c", script, "yamato", str(rootfs), str(tmp), f"{size_mb}M"])
    os.replace(tmp, out)
def make_initramfs(toolbox: Path, out: Path) -> None:
    c = core()
    head = c.cpio_build(
        [
            {"path": "init", "kind": "file", "mode": 0o755, "data": (toolbox / "yainit").read_bytes()},
            {"path": "dev", "kind": "dir", "mode": 0o755},
            {"path": "dev/console", "kind": "char", "mode": 0o600, "major": 5, "minor": 1},
        ]
    )
    body = c.cpio_pack_dir(str(toolbox), "yamato.ro", 0, 0)
    atomic_write(out, gzip.compress(c.cpio_join([head, body]), compresslevel=6, mtime=0))
def _newer(tree: Path, than: Path) -> bool:
    limit = than.stat().st_mtime
    for dirpath, _dirs, names in os.walk(tree):
        for name in names:
            try:
                if os.lstat(os.path.join(dirpath, name)).st_mtime > limit:
                    return True
            except OSError:
                continue
    return False
