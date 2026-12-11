from __future__ import annotations
import time
from dataclasses import dataclass
from pathlib import Path
from . import image, importer, inventory
from .agent import Agent, AgentError
from .emu import Emu, EmuError
from .project import Project
from .ui import die, dim, info, ok, step, warn
from .util import tail_text
BOOT_DONE = "boot plan done"
BOOT_HANDOVER = "running as the firmware's init"
SETTLE_QUIET = 10.0
SETTLE_MIN = 30.0
CHAIN_QUIET = 45.0
SCALE_MIN, SCALE_MAX = 0.75, 1.33
CLOCK_RESTARTS = 2
def prepare(
    firmware: Path | None,
    project: Project | None = None,
    *,
    name: str | None = None,
    force: bool = False,
    arch: str | None = None,
    rebuild: bool = False,
) -> Project:
    if firmware is not None:
        project = importer.import_firmware(firmware, name=name, force=force, arch=arch)
    assert project is not None
    image.build(project, force=rebuild)
    return project
def bring_up(
    project: Project, *, timeout: float = 120.0, wait_boot_done: bool = True, clock_restarts: int = CLOCK_RESTARTS
) -> tuple[Emu, Agent, float]:
    t0 = time.time()
    emu = Emu(project)
    was_running = emu.running()
    if not was_running:
        step("starting qemu")
        emu.start()
    agent = Agent(emu)
    if not was_running:
        agent.seen.clear()
    meta = _wait_agent(emu, agent, t0 + timeout)
    if meta is None:
        die(f"no agent answer within {timeout:.0f}s. serial tail:\n" + _indent(emu.serial_tail(3000)))
    took = time.time() - t0
    if not was_running:
        ok(f"guest ready in {took:.1f}s")
        if check_clock(agent) is False:
            if clock_restarts > 0:
                warn(f"restarting guest to recalibrate the clock ({clock_restarts - 1} more)")
                emu.stop()
                return bring_up(project, timeout=timeout, wait_boot_done=wait_boot_done, clock_restarts=clock_restarts - 1)
            warn(f"clock still wrong after {CLOCK_RESTARTS} restarts: do not trust guest time")
        if wait_boot_done:
            _wait_boot(emu, agent, t0 + timeout)
            agent.save_seen()
    return emu, agent, took
@dataclass
class _Reading:
    scale: float | None
    inner: float | None
    waited: float
    gave_up: bool
def check_clock(agent: Agent, seconds: float = 2.0) -> bool | None:
    try:
        t = time.monotonic()
        idle = agent.run("true", timeout_ms=8000)
        lane = time.monotonic() - t
    except (AgentError, EmuError):
        idle = None
    if idle is not None and idle.timed_out and lane < 4:
        warn(_clock_wrong(f"at least {8 / max(lane, 0.05):.0f}x fast"))
        return False
    if idle is None or not idle.ok or idle.via == "console":
        warn("clock check skipped: guest ran no command at all (not a clock problem)")
        return None
    probe = f"a=$(cut -d' ' -f1 /proc/uptime); sleep {seconds:g}; b=$(cut -d' ' -f1 /proc/uptime); echo $a $b"
    for attempt in range(2):
        r = _read_clock(agent, probe, seconds, lane)
        if (
            r.scale is not None
            and SCALE_MIN <= r.scale <= SCALE_MAX
            and (r.inner is None or abs(r.inner - seconds) <= 0.15 * seconds)
        ):
            return True
        if attempt == 0 and not (r.scale is not None and (r.gave_up or r.scale > SCALE_MAX)):
            continue
        break
    if r.scale is None:
        if r.gave_up:
            warn(f"sleep {seconds:g} in the guest never returned (waited {r.waited:.0f}s): no timer interrupts")
            return False
        warn("clock check skipped: answer was not two uptimes (see state/emu.log)")
        return None
    if SCALE_MIN <= r.scale <= SCALE_MAX:
        warn(f"guest slept {seconds:g}s but its clock advanced {r.inner:g}s twice: host stalled, guest clock is fine")
        return True
    warn(_clock_wrong(_how_wrong(r)))
    return False
def _how_wrong(r: _Reading) -> str:
    if r.scale > SCALE_MAX:
        return f"at least {r.scale:.0f}x fast"
    if r.gave_up:
        return f"at least {1 / r.scale:.1f}x slow"
    return f"{1 / r.scale:.1f}x slow"
def _read_clock(agent: Agent, probe: str, seconds: float, lane: float) -> _Reading:
    t = time.monotonic()
    try:
        res = agent.run(probe, timeout_ms=int(seconds * 12 * 1000))
    except (AgentError, EmuError):
        waited = time.monotonic() - t
        return _Reading(seconds / waited, None, waited, True)
    waited = time.monotonic() - t
    got = _two_uptimes(res)
    inner = got[1] - got[0] if got else None
    if inner is not None and inner > 0:
        return _Reading(inner / max(waited - lane, 0.05), inner, waited, False)
    if res.timed_out and waited < seconds:
        return _Reading(seconds / max(waited - lane, 0.05), None, waited, True)
    return _Reading(None, inner, waited, res.timed_out)
def _clock_wrong(how: str) -> str:
    return f"guest clock {how}: the host stepped its clock while the kernel calibrated. guest timings are unreliable"
def _two_uptimes(r) -> tuple[float, float] | None:
    parts = r.text.split()
    if r.timed_out or len(parts) != 2:
        return None
    try:
        return float(parts[0]), float(parts[1])
    except ValueError:
        return None
def reboot_firmware(project: Project, timeout: float = 150.0) -> tuple[Emu, Agent, float]:
    emu = Emu(project)
    agent = Agent(emu)
    step("rebooting firmware")
    old_boot = agent.boot_id()
    t0 = time.time()
    agent.reboot()
    agent.seen.clear()
    while time.time() < t0 + 30:
        try:
            if agent.ping(timeout_ms=1500, fallback=False) and agent.boot_id() not in ("", old_boot):
                break
        except (AgentError, EmuError):
            pass
        time.sleep(0.2)
    else:
        die("firmware did not reboot. serial tail:\n" + _indent(emu.serial_tail(3000)))
    return recover(project, timeout, since=t0)
def recover(project: Project, timeout: float = 150.0, since: float | None = None) -> tuple[Emu, Agent, float]:
    emu = Emu(project)
    agent = Agent(emu)
    t0 = time.time() if since is None else since
    if _wait_agent(emu, agent, t0 + timeout) is None:
        die(f"firmware not back within {timeout:.0f}s. serial tail:\n" + _indent(emu.serial_tail(3000)))
    ok(f"firmware rebooted, ready after {time.time() - t0:.1f}s")
    if not _wait_boot(emu, agent, t0 + timeout, wait_plan=False):
        warn("services did not settle before the deadline")
    agent.save_seen()
    return emu, agent, time.time() - t0
def _wait_boot(emu: Emu, agent: Agent, deadline: float, wait_plan: bool = True) -> bool:
    if wait_plan:
        shown = ""
        while time.time() < deadline:
            if emu.serial_wait(BOOT_DONE, 5_000):
                info("boot plan done")
                break
            if emu.serial_wait(BOOT_HANDOVER, 200):
                info("boot plan handed over to the firmware's init")
                break
            try:
                now = _boot_progress(agent)
            except (AgentError, EmuError):
                now = ""
            if now and now != shown:
                info(dim(f"  boot plan: {now}"))
                shown = now
        else:
            warn("boot plan not finished by the deadline: auditing what is up (yamato logs)")
            return False
    return _wait_settle(agent, deadline)
def _wait_settle(agent: Agent, deadline: float, quiet: float = SETTLE_QUIET, chain_quiet: float = CHAIN_QUIET) -> bool:
    seen: set[str] = set()
    t0 = since = time.time()
    newest = ""
    boot = agent.boot
    chain: list[str] = []
    chain_last: list[str] = []
    chain_since = time.time()
    chain_told: tuple[str, ...] = ()
    chain_printed = 0.0
    while time.time() < deadline:
        try:
            procs = agent.procs()
            names = {p.name for p in procs if p.name}
            chain = inventory.chain_labels(inventory.boot_chain(procs))
        except (AgentError, EmuError):
            names = set()
        now = time.time()
        if agent.boot and agent.boot != boot:
            boot = agent.boot
            seen, t0, since, newest = set(), now, now, ""
            chain, chain_last, chain_since, chain_told = [], [], now, ()
            info("firmware rebooted during the watch, waiting again")
        fresh = names - seen
        if fresh:
            seen |= fresh
            newest = ",".join(sorted(fresh)[:4])
            since = now
        if chain:
            if chain != chain_last:
                chain_last, chain_since = chain, now
            told = tuple(chain[1:2]) or tuple(chain)
            if (told != chain_told and now - chain_printed >= 3) or now - chain_printed >= 15:
                shown = [c if len(c) <= 28 else c[:27] + "…" for c in chain[:3] if c]
                info(dim(f"  boot scripts: {' → '.join(shown)}"))
                chain_told, chain_printed = told, now
            if now - chain_since < chain_quiet:
                time.sleep(2)
                continue
        if not fresh and now - since >= quiet and now - t0 >= SETTLE_MIN:
            if newest:
                info(f"  {len(seen)} processes up, last: {newest}")
            return True
        if now < deadline:
            time.sleep(2)
    return False
def _boot_progress(agent: Agent) -> str:
    r = agent.run("tail -n 3 /yamato/log/boot.log", timeout_ms=4000)
    lines = [ln.strip() for ln in r.text.splitlines() if ln.strip()]
    for ln in reversed(lines):
        if ln.startswith("[yamato] "):
            return ln[len("[yamato] ") :].strip()
    return lines[-1] if lines else ""
def ensure_running(project: Project, wait_services: bool = False) -> tuple[Emu, Agent]:
    emu, agent, _ = bring_up(project, timeout=120.0 if wait_services else 60.0, wait_boot_done=wait_services)
    return emu, agent
def _wait_agent(emu: Emu, agent: Agent, deadline: float) -> dict | None:
    while time.time() < deadline:
        meta = agent.ping(timeout_ms=2500, fallback=time.time() > deadline - 20)
        if meta:
            return meta
        st = emu.status()
        if st is None:
            die("supervisor exited. its output:\n" + _indent(tail_text(emu.state / "emu.log", 2500)))
        if not st.get("running"):
            die("qemu exited. serial tail:\n" + _indent(emu.serial_tail(2000)))
        time.sleep(0.2)
    return None
def _indent(text: str) -> str:
    return "".join("  " + line.rstrip("\r") + "\n" for line in text.splitlines()[-25:])
