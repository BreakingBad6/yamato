from __future__ import annotations
from . import config, inventory, ports, repair
from .agent import Agent
from .project import Project
from .ui import info, item, ok, step, warn
def services_report(project: Project, agent: Agent) -> dict:
    expected = inventory.expected_daemons(project.paths.rootfs, agent)
    procs = agent.procs()
    running = inventory.running_map(procs, list(expected))
    live = {p.name for p in procs if p.name}
    boot = agent.boot
    gone = [s for n, s in agent.seen.items() if inventory.is_daemon(n) and n not in live and s.boot == boot]
    ignored = set(project.meta.get("services_ignored", []))
    daemons = sorted(n for n in live if n in expected or inventory.is_daemon(n))
    return {
        "expected": expected,
        "running": running,
        "missing": [n for n in expected if n not in running and n not in ignored],
        "daemons": daemons,
        "gone": sorted((s for s in gone if s.name not in ignored), key=lambda s: -s.polls),
        "ignored": sorted(n for n in ignored if n in expected or n in {s.name for s in gone}),
        "chain": inventory.chain_labels(inventory.boot_chain(procs)),
        "fs_errors": agent.run("dmesg | grep -a 'EXT[234]-fs' | grep -a -c -E 'error|warning'", timeout_ms=4000).text.strip(),
    }
def show_services(rep: dict) -> None:
    ok(f"{len(rep['running'])} daemons up")
    extra = [n for n in rep["daemons"] if n not in rep["expected"]]
    if extra:
        info(f"  not in inventory: {' '.join(extra)}")
    if rep["missing"]:
        names = " ".join(rep["missing"][:12])
        info(f"  {len(rep['missing'])} not running: {names}{' ...' if len(rep['missing']) > 12 else ''}")
    if rep["gone"]:
        info("  died after start: " + " ".join(f"{s.name} ({s.last - s.first:.0f}s)" for s in rep["gone"][:8]))
    if rep["ignored"]:
        info(f"  ignored: {' '.join(rep['ignored'])}")
    if rep["chain"]:
        warn(f"boot scripts still running: {' → '.join(rep['chain'])}")
    if rep["fs_errors"] not in ("", "0"):
        warn(f"filesystem errors on the guest disk ({rep['fs_errors']} in dmesg): yamato reset gives a clean image")
def forward(project: Project, agent: Agent) -> None:
    from .emu import Emu
    step("forwarding ports")
    ports.forward_ports(project, agent)
    rules = [r for r in Emu(project).status()["hostfwd"] if r["guest_port"] != config.AGENT_PORT]
    for r in rules:
        addr = r.get("guest_addr") or config.MGMT_IP
        probe = ports.probe(r["host_port"], r["guest_port"], addr)
        host = ports.url(r["host_port"], r["guest_port"]) if probe.startswith("HTTP") else f"127.0.0.1:{r['host_port']}"
        item(f"{host} → {addr}:{r['guest_port']}  {probe}")
    if not rules:
        warn("no listening TCP ports in the guest")
def run(project: Project, agent: Agent, fix: bool = True) -> dict:
    from . import boot
    from .emu import Emu
    step("checking services")
    rep = services_report(project, agent)
    if repair.rebooting(rep):
        info("firmware is rebooting, waiting for it")
        _emu, agent, _t = boot.recover(project)
        rep = services_report(project, agent)
    show_services(rep)
    if fix and repair.run(project, agent, rep):
        agent.save_seen()
        step("restarting guest so patches take effect")
        Emu(project).stop()
        _emu, agent, _t = boot.bring_up(project, timeout=180.0)
        rep = services_report(project, agent)
        show_services(rep)
    forward(project, agent)
    agent.save_seen()
    return rep
