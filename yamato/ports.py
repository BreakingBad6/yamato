from __future__ import annotations
import re
from typing import TYPE_CHECKING
from . import config
from .project import Project
if TYPE_CHECKING:
    from .agent import Agent
    from .emu import Emu
EPHEMERAL = 32768
def pick_host_port(guest_port: int, taken: set[int]) -> int:
    from .util import port_in_use
    for cand in (guest_port, *range(8000 + guest_port, 8040 + guest_port), *range(20000 + guest_port, 20040 + guest_port)):
        if cand >= 1024 and cand not in taken and not port_in_use(cand):
            return cand
    raise RuntimeError(f"no free host port for guest port {guest_port}")
def guest_addrs(agent: Agent) -> list[tuple[str, str]]:
    out = []
    iface = ""
    for line in agent.run("ifconfig -a").text.splitlines():
        if line.strip() and not line[:1].isspace():
            iface = line.split()[0].rstrip(":")
        m = re.search(r"inet addr:(\d+\.\d+\.\d+\.\d+)", line)
        if m and m.group(1) not in ("127.0.0.1", config.MGMT_IP):
            out.append((iface, m.group(1)))
    return out
def service_addr(addrs: list[tuple[str, str]], port_addr: str) -> str:
    if port_addr not in ("0.0.0.0", "::"):
        return port_addr
    for iface, addr in addrs:
        if iface.startswith("br"):
            return addr
    return addrs[0][1] if addrs else config.MGMT_IP
def reserved_elsewhere(project: Project) -> set[int]:
    return {
        int(p["host"])
        for other in Project.all()
        if other.dir != project.dir
        for p in other.meta.get("ports", []) + other.meta.get("auto_ports", [])
    }
def forward_ports(project: Project, agent: Agent) -> list[tuple[int, int, str]]:
    from .emu import Emu
    emu = Emu(project)
    addrs = guest_addrs(agent)
    rules = emu.status()["hostfwd"]
    have = {(r.get("guest_addr") or config.MGMT_IP, r["guest_port"]): r["host_port"] for r in rules}
    taken = {r["host_port"] for r in rules} | reserved_elsewhere(project)
    auto = project.meta.setdefault("auto_ports", [])
    want: dict[tuple[str, int], None] = {}
    for p in sorted(agent.ports(), key=lambda x: (x.port, x.addr)):
        if p.proto not in ("tcp", "tcp6") or p.port >= EPHEMERAL or p.port == config.AGENT_PORT or ":" in p.addr or p.addr.startswith("127."):
            continue
        want.setdefault((service_addr(addrs, p.addr), p.port), None)
    for old in list(auto):
        if (old["guest_addr"], old["guest"]) not in want:
            emu.request("hostfwd_remove", proto="tcp", host_port=old["host"])
            taken.discard(old["host"])
            if have.get((old["guest_addr"], old["guest"])) == old["host"]:
                del have[(old["guest_addr"], old["guest"])]
            auto.remove(old)
    done: list[tuple[int, int, str]] = []
    for addr, guest_port in sorted(want):
        if (addr, guest_port) in have:
            continue
        host = pick_host_port(guest_port, taken)
        emu.request("hostfwd_add", proto="tcp", host_port=host, guest_port=guest_port, guest_addr=addr)
        taken.add(host)
        have[(addr, guest_port)] = host
        auto.append({"proto": "tcp", "host": host, "guest": guest_port, "guest_addr": addr})
        done.append((guest_port, host, addr))
    project.save()
    return done
HTTP_PORTS = (80, 443, 8000, 8008, 8080, 8443)
def probe(host_port: int, guest_port: int, guest_addr: str) -> str:
    import http.client
    import socket
    import ssl
    try:
        with socket.create_connection(("127.0.0.1", host_port), timeout=5):
            pass
    except OSError as e:
        return f"down ({e.strerror or e})"
    if guest_port not in HTTP_PORTS:
        return "open"
    try:
        if guest_port in (443, 8443):
            conn = http.client.HTTPSConnection("127.0.0.1", host_port, timeout=6, context=ssl._create_unverified_context())
        else:
            conn = http.client.HTTPConnection("127.0.0.1", host_port, timeout=6)
        conn.request("GET", "/", headers={"Host": guest_addr})
        resp = conn.getresponse()
        title = re.search(r"<title>(.*?)</title>", resp.read(65536).decode("utf-8", "replace"), re.I | re.S)
        return f"HTTP {resp.status} {resp.reason}" + (f": {title.group(1).strip()[:60]}" if title else "")
    except (OSError, http.client.HTTPException) as e:
        return f"not HTTP ({e.__class__.__name__})"
    finally:
        conn.close()
def url(host_port: int, guest_port: int) -> str:
    scheme = "https" if guest_port in (443, 8443) else "http"
    return f"{scheme}://127.0.0.1:{host_port}"
