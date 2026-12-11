from __future__ import annotations
import lzma
import os
import re
import shutil
import subprocess
import tarfile
import time
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from . import config
from .project import Project, tool_env
from .ui import die, info, item, ok, step, warn
from .util import human, run, slugify, tree_stats
UNBLOB_TIMEOUT = 15 * 60
MIN_CANDIDATE = 200_000
MAX_DECOMPRESSED = 512 << 20
RAW_MAGICS = [
    ("squashfs-le", b"hsqs"),
    ("squashfs-be", b"sqsh"),
    ("romfs", b"-rom1fs-"),
    ("cramfs-le", b"\x45\x3d\xcd\x28"),
    ("cramfs-be", b"\x28\xcd\x3d\x45"),
    ("trx", b"HDR0"),
    ("uimage", b"\x27\x05\x19\x56"),
    ("ubi", b"UBI#"),
    ("cpio", b"070701"),
    ("dlink-shrs", b"SHRS"),
    ("gzip", b"\x1f\x8b\x08"),
    ("xz", b"\xfd7zXZ\x00"),
    ("bzip2", b"BZh"),
    ("zstd", b"\x28\xb5\x2f\xfd"),
    ("lz4", b"\x04\x22\x4d\x18"),
]
MAX_HITS = 6
_ARTIFACT_DIR = re.compile(r"^(?P<base>.+?)(\.extracted|_extracted|\.extract|_extract)$")
def import_firmware(firmware: Path, name: str | None = None, force: bool = False, arch: str | None = None) -> Project:
    firmware = Path(firmware).expanduser().resolve()
    slug = slugify(name or firmware.stem)
    root = config.PROJECTS_DIR / slug
    if (root / "project.yaml").is_file() and not force:
        project = Project.load(root)
        info(f"project {project.name} already exists at {root} (--force re-imports)")
        return project
    t0 = time.time()
    step(f"importing {firmware.name} ({human(firmware.stat().st_size)}) as {slug}")
    if root.exists():
        shutil.rmtree(root)
    paths = Project(root, {"name": slug}).paths
    for d in (paths.firmware, paths.extract, paths.images, paths.share, paths.state):
        d.mkdir(parents=True, exist_ok=True)
    keep = paths.firmware / firmware.name
    if firmware != keep:
        shutil.copy2(firmware, keep)
    meta = {"name": slug, "created": time.strftime("%Y-%m-%dT%H:%M:%S"), "firmware": str(keep), "patches": [], "ports": []}
    project = Project(root, meta)
    step("unpacking archives")
    candidates = unpack_archives(keep, paths.extract / "unpacked")
    step(f"extracting {len(candidates)} files (unblob)")
    with ThreadPoolExecutor(3) as pool:
        list(pool.map(lambda f: run_unblob(f, paths.extract), candidates))
    rootfs = find_rootfs(paths.extract)
    if rootfs is None:
        step("no root filesystem from unblob, carving by signature")
        carved = carve_all(candidates, paths.extract / "carve")
        if carved:
            info(f"carved {len(carved)}:")
            for c in carved:
                item(f"{human(c.stat().st_size):>10}  {c.name}")
            with ThreadPoolExecutor(3) as pool:
                list(pool.map(lambda f: run_unblob(f, paths.extract / "carve"), carved))
            rootfs = find_rootfs(paths.extract)
    if rootfs is None:
        die(f"no root filesystem found. extraction output is in {paths.extract} (the firmware may be encrypted, or a format yamato does not know)")
    ok(f"root filesystem: {rootfs.relative_to(paths.extract)}")
    step("copying rootfs")
    run(["cp", "-a", f"{rootfs}/.", str(paths.rootfs)])
    removed = cleanup_artifacts(paths.rootfs)
    nfiles, total, _ = tree_stats(paths.rootfs)
    ok(f"{nfiles} files, {human(total)}" + (f", {removed} unblob leftovers removed" if removed else ""))
    step("detecting architecture")
    arch_info = detect_arch(paths.rootfs)
    meta["arch"] = arch if arch else arch_info["arch"]
    if arch and arch != arch_info["arch"]:
        warn(f"using {arch} from --arch (detected {arch_info['arch']})")
    meta["arch_detail"] = arch_info
    meta["init_style"] = init_style(paths.rootfs)
    meta["rootfs_from"] = str(rootfs.relative_to(paths.extract))
    project.save()
    ok(f"{meta['arch']} ({arch_info['desc']}, {arch_info['libc']}, float ABI {arch_info['float_abi']}), {meta['init_style']} init, {time.time() - t0:.0f}s")
    return project
def unpack_archives(file: Path, outdir: Path, depth: int = 0) -> list[Path]:
    suffix = file.suffix.lower()
    if suffix not in {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar"} or depth >= 3:
        return [file]
    if file.stat().st_size > 2 << 30:
        warn(f"{file.name} is over 2 GB, not treated as an archive")
        return [file]
    dest = outdir / f"{depth}_{file.parent.name[:24]}_{file.stem[:40]}"
    dest.mkdir(parents=True, exist_ok=True)
    try:
        if suffix == ".zip":
            with zipfile.ZipFile(file) as z:
                z.extractall(dest)
        elif suffix in {".tar", ".tgz", ".bz2", ".xz"}:
            with tarfile.open(file) as t:
                t.extractall(dest, filter="data")
        elif suffix == ".gz":
            with open(dest / file.stem, "wb") as out:
                subprocess.run(["gzip", "-dc", str(file)], stdout=out, check=True)
        else:
            run(["7z", "x", "-y", f"-o{dest}", str(file)])
    except Exception as e:
        warn(f"{file.name} is not an archive ({e})")
        return [file]
    found: list[Path] = []
    for child in sorted(dest.rglob("*")):
        if child.is_file() and not child.is_symlink():
            found.extend(unpack_archives(child, outdir, depth + 1))
    return found or [file]
def run_unblob(file: Path, outdir: Path) -> bool:
    outdir.mkdir(parents=True, exist_ok=True)
    log = outdir / f"{file.name}.unblob.log"
    before = set(os.listdir(outdir))
    with open(log, "wb") as err:
        try:
            subprocess.run(
                [str(config.VENV_DIR / "bin" / "unblob"), "-e", str(outdir), "-f", "--log", str(log) + ".trace", str(file)],
                stdout=err,
                stderr=subprocess.STDOUT,
                env=tool_env(),
                stdin=subprocess.DEVNULL,
                timeout=UNBLOB_TIMEOUT,
            )
        except subprocess.TimeoutExpired:
            warn(f"unblob timed out on {file.name}")
        except OSError as e:
            warn(f"unblob failed to start: {e}")
    return set(os.listdir(outdir)) != before
def carve_all(files: list[Path], outdir: Path) -> list[Path]:
    outdir.mkdir(parents=True, exist_ok=True)
    carved: list[Path] = []
    for file in files:
        if file.stat().st_size < MIN_CANDIDATE or file.stat().st_size > 512 << 20:
            continue
        data = file.read_bytes()
        stem = file.stem[:40]
        for kind, magic in RAW_MAGICS:
            hits = _find_all(data, magic)
            if len(hits) > 50:
                continue
            for off in hits[:MAX_HITS]:
                if len(data) - off < 4096:
                    continue
                target = outdir / f"{stem}.{kind}.{off:x}.bin"
                target.write_bytes(data[off:])
                carved.append(target)
        for off in _find_all(data, b"\x5d\x00\x00")[:MAX_HITS]:
            blob = _lzma_stream(data, off)
            if blob:
                target = outdir / f"{stem}.lzma.{off:x}.dec"
                target.write_bytes(blob)
                carved.append(target)
    return carved
def _find_all(data: bytes, needle: bytes) -> list[int]:
    hits = []
    start = 0
    while len(hits) <= 50:
        i = data.find(needle, start)
        if i < 0:
            break
        hits.append(i)
        start = i + 1
    return hits
def _lzma_stream(data: bytes, off: int) -> bytes | None:
    try:
        d = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
        out = d.decompress(data[off:], max_length=MAX_DECOMPRESSED)
    except lzma.LZMAError:
        return None
    return out if len(out) >= 4096 else None
def _score(d: Path) -> int:
    try:
        names = {e.name for e in os.scandir(d)}
    except OSError:
        return -1
    s = 0
    if "etc" in names and (d / "etc").is_dir():
        s += 5
    if "init" in names or ("sbin" in names and (d / "sbin" / "init").exists()):
        s += 5
    if "bin" in names and (d / "bin").is_dir():
        s += 3
    if (d / "etc" / "inittab").is_file():
        s += 2
    if (d / "bin" / "busybox").exists():
        s += 2
    for n in ("lib", "usr", "var", "home", "root", "opt", "www", "htdocs", "etc/init.d", "etc/rc.d", "etc/config", "lib/modules"):
        if (d / n).exists():
            s += 1
    return s
def find_rootfs(under: Path) -> Path | None:
    best: tuple[tuple[int, int], Path] | None = None
    for dirpath, dirnames, _files in os.walk(under):
        depth = Path(dirpath).relative_to(under).parts
        if len(depth) > 9:
            dirnames[:] = []
            continue
        d = Path(dirpath)
        s = _score(d)
        if s >= 9 and (best is None or (s, -len(depth)) > best[0]):
            best = ((s, -len(depth)), d)
        if s >= 14:
            dirnames[:] = []
    return best[1] if best else None
def cleanup_artifacts(rootfs: Path) -> int:
    removed = 0
    for dirpath, dirnames, _filenames in os.walk(rootfs):
        keep = []
        for name in dirnames:
            m = _ARTIFACT_DIR.match(name)
            if m and (Path(dirpath) / m.group("base")).exists():
                shutil.rmtree(Path(dirpath) / name, ignore_errors=True)
                removed += 1
            else:
                keep.append(name)
        dirnames[:] = keep
    return removed
def detect_arch(rootfs: Path) -> dict:
    from .core import core
    elves = core().scan_elfs(str(rootfs))
    votes: Counter[str] = Counter()
    seen: Counter[str] = Counter()
    libcs: Counter[str] = Counter()
    sample = None
    for e in elves:
        seen[e["arch"]] += 1
        if not e["supported"]:
            continue
        votes[e["arch"]] += 3 if e["type"] == 2 else 1
        interp = e.get("interp") or ""
        if interp:
            low = interp.lower()
            libcs["uClibc" if "uClibc" in interp else "musl" if "musl" in low else "glibc" if "ld-linux" in low or "ld.so" in low else interp] += 1
        if sample is None and e["path"] in ("bin/busybox", "sbin/init", "usr/sbin/init", "init"):
            sample = e
    if not votes:
        found = " ".join(f"{a} x{n}" for a, n in seen.most_common()) or "no ELF files"
        die(f"no executable yamato can run in the rootfs (found: {found}). yamato supports mipsel / mipseb / armel")
    arch = votes.most_common(1)[0][0]
    sample = sample or next(e for e in elves if e["arch"] == arch)
    libc = libcs.most_common(1)[0][0] if libcs else "static"
    return {
        "arch": arch,
        "desc": sample["desc"],
        "libc": libc,
        "float_abi": sample["float_abi"],
        "elf_count": len(elves),
    }
def init_style(rootfs: Path) -> str:
    if (rootfs / "etc" / "inittab").is_file():
        return "inittab"
    init = rootfs / "sbin" / "init"
    if _is_elf(init) and b"multi-call binary" not in init.read_bytes():
        return "dedicated"
    if (rootfs / "sbin" / "procd").exists() or (rootfs / "lib" / "functions" / "procd.sh").exists():
        return "procd"
    if (rootfs / "lib" / "systemd" / "systemd").exists():
        return "systemd"
    if (rootfs / "etc" / "init.d" / "rcS").is_file() or (rootfs / "etc" / "rc.d" / "rcS").is_file():
        return "rcS"
    return "unknown"
def _is_elf(path: Path) -> bool:
    try:
        return path.read_bytes()[:4] == b"\x7fELF"
    except OSError:
        return False
