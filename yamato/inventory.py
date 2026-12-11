from __future__ import annotations
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from .agent import Agent, AgentError
NON_DAEMONS = frozenset(
    """
    arping arp awk basename blkid brctl busybox cat cd chgrp chmod chown chrt clear cmp cp cut date dd df
    dirname dmesg du echo egrep env expr false fdisk find free fsck ftpget ftpput getopt grep gunzip gzip
    head hexdump hostname hwclock id ifconfig ifdown ifup insmod ionice ip iptables iptables-restore
    iptables-save ip6tables iw iwconfig iwpriv kill killall killall5 ln logger login losetup ls lsmod
    lsusb md5sum md mkdir mdev mkdosfs mke2fs mkfifo mknod modprobe more mount mv netstat nice nohup
    nslookup od openssl passwd pgrep pidof ping ping6 poweroff printf ps pwd read readlink reboot renice
    rm rmdir rmmod route sed seq setsid sh sha1sum sha256sum sleep sort split ssh start-stop-daemon stat su
    sulogin swapoff swapon sync sysctl tail tar tc telnet test time timeout top touch tr traceroute true
    umount uname uniq unzip uptime usleep vi wait wc wget which xargs xz yes zcat
    config config_get config_get_bool config_foreach config_load uci uci_get uci_set getfirm setfirm
    json_init json_add_object json_close_object json_load json_select json_dump json_is_a
    devdata devconf xmldbc xmldbc_dump seama mfc rgbin et wl wlctl nvram mtd flash crc32 upgrade
    event svchlper rc ubus lua php ephp lst fw_setenv fw_printenv diag led load_modules
    lock ulimit umask set unset export eval exec source exit return trap let local function shift
    if then else elif fi for while until case esac do done in test2 brace
    """
    .split()
)
DAEMON_HINTS = frozenset(
    """
    crond cron syslogd klogd logd httpd uhttpd lighttpd nginx thttpd boa goahead dnsmasq udhcpd dhcpd
    dropbear sshd telnetd udhcpc ntpd ntpclient chrony hostapd wpa_supplicant miniupnpd upnpd smbd nmbd
    vsftpd proftpd ftpd tftpd lld2d lldpd avahi-daemon mDNSResponder mdnsd routed zebra openl2tpd
    xl2tpd pppd pptpd radiusd wifidog splashd inadyn openvpn transmission-daemon aria2c minidlna
    mediatomb udpxy radvd dhcp6s dhcp6c odhcpd dhcpcd dhclient snmpd gpiod hotplug2 udevd watchdogd
    monit collectd zabbix_agentd fileaccessd hotplugd arpmonitor portt ddnsd cpuload.sh
    """
    .split()
)
def is_daemon(name: str) -> bool:
    return bool(name) and name not in NON_DAEMONS and (name in DAEMON_HINTS or name.endswith("d"))
_INIT_BINS = ("init", "sbin/init", "usr/sbin/init", "sbin/rc", "sbin/procd", "usr/sbin/procd", "sbin/servd", "usr/sbin/servd")
_LIB_DIRS = ("lib", "usr/lib", "lib64", "usr/local/lib")
_BIN_DIRS = ("sbin", "usr/sbin", "bin", "usr/bin", "usr/local/sbin", "usr/local/bin")
_PATH_IN_ELF = re.compile(rb"(?<=\x00)((?:/usr)?/s?bin/[\w./-]+)(?=\x00)")
def _is_elf(path: Path) -> bool:
    try:
        return path.read_bytes()[:4] == b"\x7fELF"
    except OSError:
        return False
def init_blobs(rootfs: Path) -> list[bytes]:
    from .core import core
    blobs: list[bytes] = []
    for rel in _INIT_BINS:
        path = rootfs / rel
        if not _is_elf(path):
            continue
        blobs.append(path.read_bytes())
        try:
            needed = core().elf_info(str(path))["needed"]
        except ValueError:
            needed = []
        for lib in needed:
            for d in _LIB_DIRS:
                if (rootfs / d / lib).is_file():
                    blobs.append((rootfs / d / lib).read_bytes())
                    break
    return blobs
def find_binary(rootfs: Path, name: str) -> str:
    return next((f"{d}/{name}" for d in _BIN_DIRS if (rootfs / d / name).is_file()), "")
def firmware_command(rootfs: Path, cmdline: str) -> str:
    words = cmdline.split(maxsplit=1)
    if not words or "/" in words[0]:
        return cmdline
    found = find_binary(rootfs, words[0])
    return f"/{found}{f' {words[1]}' if len(words) > 1 else ''}" if found else cmdline
def binary_daemons(rootfs: Path) -> dict[str, str]:
    found: dict[str, str] = {}
    for blob in init_blobs(rootfs):
        for m in _PATH_IN_ELF.finditer(blob):
            exe = m.group(1).decode()
            name = os.path.basename(exe)
            if is_daemon(name) and name not in found and (rootfs / exe.lstrip("/")).is_file():
                found[name] = exe
        for name in {n.decode() for n in re.findall(rb"(?:restart|stop)_([a-z][a-z0-9_]{1,24})\x00", blob)}:
            path = find_binary(rootfs, name)
            if path and name not in found:
                found[name] = "/" + path
    return found
def expected_daemons(rootfs: Path, agent: Agent) -> dict[str, str]:
    out = dict(binary_daemons(rootfs))
    for u in boot_units(rootfs) + service_units(agent):
        for name, via in u.via.items():
            out.setdefault(name, via)
    return out
_RC_DIRS = ("etc/rc.d", "etc/init.d", "etc/init0.d", "etc/rcS.d")
_RC_FILES = (
    "etc/init.d/rcS",
    "etc/rc.d/rcS",
    "etc/init.d/rc",
    "etc/rc.d/rc.sysinit",
    "etc/init.d/rc.sysinit",
    "etc/init.d/boot",
    "etc/init0.d/rcS",
    "etc/rc.local",
)
_GLOB_TOKEN = re.compile(r"(/[\w./-]+/)(\$1|S\?\?\*?|S\*|\*)")
_PLAIN_SCRIPT = re.compile(r"^\s*(/etc/[\w./-]+)\s*$", re.M)
_SPLIT = re.compile(r"(&&|\|\||;|\||&)")
_VAR = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_ASSIGN_PATH = re.compile(r"^[ \t]*([A-Za-z_][A-Za-z0-9_]*)=[\"']?(/\S+?)[\"']?[ \t]*$", re.M)
_WRAPPERS = {"nohup", "nice", "env", "time", "exec", "command", "then", "do", "else", "!", "{", "(", "}"}
_SSD_VALUE_OPTS = {"-x", "-a", "--exec", "--startas", "-n", "--name", "-p", "--pidfile"}
@dataclass
class Facts:
    daemons: dict[str, str] = field(default_factory=dict)
    modules: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
@dataclass
class Unit:
    name: str
    kind: str
    start: str
    path: str | None = None
    stop: str | None = None
    daemons: list[str] = field(default_factory=list)
    via: dict[str, str] = field(default_factory=dict)
    modules: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
def parse_inittab(text: str) -> list[tuple[str, str, str, str]]:
    out = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or len(line.split(":", 3)) < 4:
            continue
        rid, levels, action, proc = line.split(":", 3)
        out.append((rid.strip() or "-", levels.strip(), action.strip(), proc.strip().rstrip("\r")))
    return out
def analyze_script(text: str) -> Facts:
    f = Facts()
    seen_mod: set[str] = set()
    paths = dict(_ASSIGN_PATH.findall(text))
    for raw in text.splitlines():
        code = _strip_comment(raw)
        if not code or code.startswith("#!"):
            continue
        for m in re.finditer(r"\b(?:insmod|modprobe)\s+(?:-\S+\s+)*([/\w.$()-]+)", code):
            mod = os.path.basename(m.group(1)).removesuffix(".ko")
            if mod and mod not in seen_mod:
                seen_mod.add(mod)
                f.modules.append(mod)
        for name in re.findall(r"\bservice\s+([\w.-]+)\s+(?:start|restart)", code):
            if name not in f.services:
                f.services.append(name)
        for path in re.findall(r"(/etc/(?:init\.d|rc\.d|init0\.d)/[\w.-]+)\s+start\b", code):
            if path not in f.services:
                f.services.append(path)
        parts = _SPLIT.split(code)
        for i, piece in enumerate(parts[::2]):
            _scan_command(piece, f, 2 * i + 1 < len(parts) and parts[2 * i + 1] == "&", paths)
    return f
def _expand(word: str, paths: dict[str, str]) -> str:
    bare = word.strip("\"'")
    return paths.get(bare[1:].rstrip("}").lstrip("{"), word) if bare.startswith("$") else word
def _scan_command(piece: str, f: Facts, background: bool = False, paths: dict[str, str] | None = None) -> None:
    words = [_expand(w, paths or {}) for w in piece.split()]
    while words and (words[0] in _WRAPPERS or _VAR.match(words[0])):
        if words.pop(0) in ("nice", "env", "time"):
            while words and words[0].startswith("-"):
                if words.pop(0) == "-n" and words and words[0].lstrip("-").isdigit():
                    words.pop(0)
    if not words:
        return
    cmd = words[0].strip("\"'`")
    base = os.path.basename(cmd)
    if base in ("service_start", "service_daemon", "service_daemonize", "procd_set_param") and len(words) > 1:
        if base == "procd_set_param" and words[1] != "command":
            return
        for w in words[2 if base == "procd_set_param" else 1 :]:
            if not w.startswith("-") and "$" not in w.split("/")[0]:
                _add(f, os.path.basename(w.strip("\"'`")), "procd" if base == "procd_set_param" else "service_start")
                break
        return
    if base == "start-stop-daemon":
        for i, w in enumerate(words[1:-1], start=2):
            if w in _SSD_VALUE_OPTS:
                v = words[i].strip("\"'")
                _add(f, v if w in ("-n", "--name") else os.path.basename(v).removesuffix(".pid"), "start-stop-daemon")
        return
    if base in NON_DAEMONS or cmd.startswith(("$", "`", "-", "\"", "{")):
        return
    is_path = cmd.startswith(("/sbin", "/bin", "/usr/", "/etc/", "/lib/", "/opt/", "/var/", "./"))
    if base in DAEMON_HINTS or (base.endswith("d") and (is_path or background)):
        _add(f, base, "service_start" if is_path else "daemon-name")
def _add(f: Facts, name: str, via: str) -> None:
    name = name.strip("{}")
    if name and not name.startswith("-") and re.fullmatch(r"[\w.-]+", name) and name not in f.daemons and name not in NON_DAEMONS:
        f.daemons[name] = via
def _strip_comment(raw: str) -> str:
    out, quote = [], ""
    for ch in raw:
        if quote:
            out.append(ch)
            if ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
            out.append(ch)
        elif ch == "#":
            break
        else:
            out.append(ch)
    return "".join(out).strip()
def _read(path: Path) -> str | None:
    try:
        if path.is_symlink() and not path.exists():
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\0" in data[:4096]:
        return None
    return data.decode("utf-8", "replace")
def _is_script(rootfs: Path, rel: str) -> bool:
    return _read(rootfs / rel.lstrip("/")) is not None
def _unit_from_script(rootfs: Path, real: Path, name: str, arg: str, kind: str) -> Unit | None:
    text = _read(real)
    if text is None:
        return None
    rel = "/" + os.path.relpath(real, rootfs)
    f = analyze_script(text)
    return Unit(
        name=name,
        kind=kind,
        path=rel,
        start=f"{rel} {arg}".strip(),
        stop=f"{rel} stop",
        daemons=list(f.daemons),
        via=dict(f.daemons),
        modules=f.modules,
        services=f.services,
    )
def boot_units(rootfs: Path) -> list[Unit]:
    units: list[Unit] = []
    used: set[str] = set()
    inittab = _read(rootfs / "etc" / "inittab")
    if inittab:
        for rid, _levels, action, proc in parse_inittab(inittab):
            if action not in ("sysinit", "wait", "once", "respawn", "askfirst"):
                continue
            m = re.match(r"^(/\S+)(.*)$", proc)
            if m and _is_script(rootfs, m.group(1)) and m.group(1).startswith("/etc/"):
                units += _expand_rc(rootfs, m.group(1), used, 0)
            else:
                f = analyze_script(proc)
                units.append(Unit(rid or proc, "inittab", start=proc, daemons=list(f.daemons), via=dict(f.daemons)))
    for rel in _RC_FILES:
        if rel in used or not _is_script(rootfs, rel):
            continue
        units += _expand_rc(rootfs, "/" + rel, used, 0)
    if not units:
        units += _dir_units(rootfs, "etc/rc.d", "S", True, used)
    if not units:
        units += _dir_units(rootfs, "etc/init.d", "S", False, used)
    return merge_units(units)
def _expand_rc(rootfs: Path, rel: str, used: set[str], depth: int) -> list[Unit]:
    if rel in used or depth > 3:
        return []
    used.add(rel)
    text = _read(rootfs / rel.lstrip("/")) or ""
    units: list[Unit] = []
    pass_start = bool(re.search(r"\$(?:i|1|s|script|file)\s+\S", text))
    for m in _GLOB_TOKEN.finditer(text):
        d = m.group(1).strip("/")
        if not d.startswith(("etc/", "sbin/", "bin/", "usr/")):
            continue
        kind = "S" if m.group(2).startswith(("$", "S")) else ""
        units += _dir_units(rootfs, d, kind, pass_start, used)
    for plain in _PLAIN_SCRIPT.findall(text):
        if _is_script(rootfs, plain):
            units += _expand_rc(rootfs, plain, used, depth + 1)
    if units:
        return units
    return [_unit_from_script(rootfs, rootfs / rel.lstrip("/"), os.path.basename(rel), "", "init-script")]
def _dir_units(rootfs: Path, d: str, kind: str, pass_start: bool, used: set[str]) -> list[Unit]:
    base = rootfs / d
    if not base.is_dir():
        return []
    units = []
    want = (lambda n: n.startswith("S") and n[1:3].isdigit()) if kind == "S" else (lambda n: not n.startswith(("K", ".", "rc")))
    for entry in sorted(os.listdir(base)):
        if not want(entry):
            continue
        real = Path(os.path.realpath(base / entry))
        rel = "/" + os.path.relpath(real, rootfs)
        if rel in used or rel == f"/{d}/{entry}" and d == "etc/init.d":
            continue
        name = entry[3:] if kind == "S" and entry[1:3].isdigit() else entry
        u = _unit_from_script(rootfs, real, name, "start" if pass_start else "", "init-script")
        if u:
            used.add(rel)
            units.append(u)
    return units
def service_units(agent: Agent) -> list[Unit]:
    out: list[Unit] = []
    for d in ("/var/servd", "/var/run/servd"):
        try:
            r = agent.run(
                f"cd {d} 2>/dev/null || exit; for f in *_start.sh; do [ -f \"$f\" ] && printf '\\001%s\\n' \"$f\" && cat \"$f\" && echo; done",
                timeout_ms=30000,
            )
        except AgentError:
            continue
        scripts: dict[str, str] = {}
        for piece in ("\n" + r.text).split("\n\x01")[1:]:
            name, _, text = piece.partition("\n")
            scripts[name] = text
        for script in sorted(scripts):
            name = script[: -len("_start.sh")]
            f = analyze_script(scripts[script])
            out.append(
                Unit(
                    name,
                    "service",
                    start=f"service {name} start",
                    stop=f"service {name} stop",
                    path=f"{d}/{script}",
                    daemons=list(f.daemons),
                    via=dict(f.daemons),
                    services=f.services,
                )
            )
        if out:
            break
    return out
def resolve_services(units: list[Unit], rootfs: Path) -> None:
    for u in units:
        for svc in u.services:
            cands = [svc.lstrip("/")] if svc.startswith("/") else [f"etc/init.d/{svc}", f"etc/init.d/{svc}.sh", f"etc/rc.d/{svc}"]
            for c in cands:
                text = _read(rootfs / c)
                if text is None:
                    continue
                for name, via in analyze_script(text).daemons.items():
                    if name not in u.daemons:
                        u.daemons.append(name)
                        u.via.setdefault(name, via)
                break
def _tokens(cmdline: str) -> set[str]:
    return {os.path.basename(t.strip("\"'")) for t in cmdline.replace("{", " ").replace("}", " ").split()}
_INIT_SCRIPT = re.compile(r"/etc/(?:rc\.d/|init\.d/)([\w.-]+)")
_ROOT_SCRIPT = re.compile(r"/etc/(?:rc\.d/|init\.d/)(?:rcS|rc|rc\.sysinit)\b")
def boot_chain(procs: list) -> list:
    by_pid = {p.pid: p for p in procs}
    kids: dict[int, list] = {}
    for p in procs:
        kids.setdefault(p.ppid, []).append(p)
    def is_script(p) -> bool:
        return bool(_INIT_SCRIPT.search(p.cmdline))
    def walk(top):
        chain = [top]
        while True:
            children = kids.get(chain[-1].pid, [])
            nxt = next((c for c in children if is_script(c)), None)
            if nxt is None:
                if len(children) == 1:
                    chain.append(children[0])
                return chain
            chain.append(nxt)
    tops = [p for p in procs if _ROOT_SCRIPT.search(p.cmdline)]
    if not tops:
        return []
    return max((walk(t) for t in tops), key=len)
def chain_labels(chain: list) -> list[str]:
    out = []
    for p in chain:
        m = _INIT_SCRIPT.search(p.cmdline)
        out.append(m.group(1) if m else p.cmdline.strip() or p.name)
    return out
def running_map(procs: list, daemons: list[str]) -> dict[str, list[int]]:
    have: dict[str, list[int]] = {}
    wanted = set(daemons)
    for p in procs:
        for name in _tokens(p.cmdline) & wanted:
            have.setdefault(name, []).append(p.pid)
    return have
def merge_units(units: list[Unit]) -> list[Unit]:
    seen: dict[str, Unit] = {}
    for u in units:
        old = seen.get(u.start)
        if old is None:
            seen[u.start] = u
            continue
        for name in u.daemons:
            if name not in old.daemons:
                old.daemons.append(name)
            old.via.setdefault(name, u.via.get(name, ""))
        for m in u.modules:
            if m not in old.modules:
                old.modules.append(m)
        for s in u.services:
            if s not in old.services:
                old.services.append(s)
    return list(seen.values())
