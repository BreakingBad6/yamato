from __future__ import annotations
import os
from pathlib import Path
import yaml
from . import config
from .util import atomic_write, now_iso, slugify
class Paths:
    def __init__(self, root: Path):
        self.root = root
        self.meta = root / "project.yaml"
        self.firmware = root / "firmware"
        self.extract = root / "extract"
        self.rootfs = root / "rootfs"
        self.images = root / "images"
        self.share = root / "share"
        self.state = root / "state"
        self.overlay = self.share / "overlay"
        self.nvram = self.share / "nvram"
        self.base = self.images / "rootfs.ext4"
        self.share_img = self.images / "share.ext2"
        self.disk = self.images / "disk.qcow2"
        self.initramfs = self.images / "initramfs.cpio.gz"
        self.serial_log = self.state / "serial.log"
class Project:
    def __init__(self, root: Path, meta: dict):
        self.dir = Path(root).expanduser().resolve()
        self.meta = meta
        self.paths = Paths(self.dir)
    def __repr__(self) -> str:
        return f"Project({self.name}, {self.arch})"
    @property
    def name(self) -> str:
        return self.meta.get("name", self.dir.name)
    @property
    def arch(self) -> str:
        return self.meta.get("arch", "")
    @classmethod
    def dir_for(cls, name: str) -> Path:
        return config.PROJECTS_DIR / slugify(name)
    @classmethod
    def load(cls, root: Path) -> Project:
        meta = yaml.safe_load((Path(root) / "project.yaml").read_text(encoding="utf-8"))
        return cls(Path(root), meta)
    @classmethod
    def all(cls) -> list[Project]:
        if not config.PROJECTS_DIR.is_dir():
            return []
        return [cls.load(d) for d in sorted(config.PROJECTS_DIR.iterdir()) if (d / "project.yaml").is_file()]
    @classmethod
    def resolve(cls, ref: str | None) -> Project:
        from .ui import die
        if ref:
            p = Path(ref).expanduser()
            if (p / "project.yaml").is_file():
                return cls.load(p)
            want = slugify(ref)
            d = config.PROJECTS_DIR / want
            if (d / "project.yaml").is_file():
                return cls.load(d)
            hits = [x for x in cls.all() if x.name.startswith(want)]
            if len(hits) == 1:
                return hits[0]
            if len(hits) > 1:
                die(f"'{ref}' matches several projects: " + " ".join(h.name for h in hits))
            die(f"no project named '{ref}' (yamato list)")
        cwd = Path.cwd()
        for d in (cwd, *cwd.parents):
            if (d / "project.yaml").is_file():
                return cls.load(d)
        projects = cls.all()
        if not projects:
            die("no projects yet: yamato run <firmware>")
        projects.sort(key=lambda p: p.paths.state.stat().st_mtime if p.paths.state.exists() else 0, reverse=True)
        return projects[0]
    def save(self) -> None:
        text = yaml.safe_dump(self.meta, allow_unicode=True, sort_keys=False, width=200)
        atomic_write(self.paths.meta, text)
    def patches(self) -> list[dict]:
        return self.meta.setdefault("patches", [])
    def add_patch(self, kind: str, desc: str, data: dict, source: str = "manual") -> dict:
        used = {int(p["id"][1:]) for p in self.patches()}
        n = 1
        while n in used:
            n += 1
        entry = {"id": f"p{n:03d}", "kind": kind, "desc": desc, "source": source, "when": now_iso(), "data": data}
        self.patches().append(entry)
        self.save()
        return entry
    def remove_patch(self, pid: str) -> dict | None:
        for i, p in enumerate(self.patches()):
            if p.get("id") == pid:
                del self.patches()[i]
                self.save()
                return p
        return None
def tool_env() -> dict[str, str]:
    env = dict(os.environ)
    extra = [str(config.VENV_DIR / "bin"), str(config.HOME_DIR / "bin")]
    env["PATH"] = os.pathsep.join(extra + [env.get("PATH", os.defpath)])
    return env
