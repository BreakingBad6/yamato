from __future__ import annotations
import base64
import re
from collections import Counter
from dataclasses import dataclass
from typing import Iterator
from . import inventory, ledger
from .agent import Agent
from .project import Project
from .ui import info, ok
Patch = tuple[str, str, dict]
@dataclass
class Context:
    project: Project
    agent: Agent
    report: dict
    serial: str
    def has_string(self, needle: bytes) -> bool:
        return any(needle in blob for blob in inventory.init_blobs(self.project.paths.rootfs))
def device_open_spam(ctx: Context) -> Iterator[Patch]:
    for path, n in Counter(re.findall(r"(?:Failed to open|can't open|Cannot open)[: ]+(/dev/[\w./-]+)", ctx.serial)).items():
        if n < 5:
            continue
        rules = [f"open {path} null", f"ioctl {path} * 0"]
        if path == "/dev/gpio":
            rules.insert(1, "ioctl /dev/gpio 0xc0084704 0 fill=ff:8")
        yield "stub", f"{path} missing: null device, ioctls succeed ({n} open failures on serial)", {"path": path, "rules": rules}
def self_reboot_without_hardware(ctx: Context) -> Iterator[Patch]:
    rebooted = re.search(r"device failed \d+ times, reboot", ctx.serial) or ctx.serial.count("boot chain broke") >= 2
    if rebooted and ctx.has_string(b"dev_fail_reboot"):
        yield "nvram", "no switch chip or wireless in emulation: stop the dev_fail reboot", {"key": "dev_fail_reboot", "value": "0", "keep": True}
def lan_ip_cleared(ctx: Context) -> Iterator[Patch]:
    if ctx.agent.nvget("lan_ipaddr") == b"" and ctx.has_string(b"IpAddr_Lan"):
        yield "nvram", "treat IpAddr_Lan as unset so lan_ipaddr keeps its default", {"key": "IpAddr_Lan", "unset": True}
def factory_mode_without_calibration(ctx: Context) -> Iterator[Patch]:
    if "download art tools from server" in ctx.serial and (ctx.project.paths.rootfs / "sbin/is_cal").is_file():
        content = base64.b64encode(b"#!/bin/sh\necho true\n").decode()
        yield "file", "/sbin/is_cal answers calibrated so the firmware leaves factory mode", {
            "path": "/sbin/is_cal",
            "mode": "755",
            "content_b64": content,
        }
def rebooting(report: dict) -> bool:
    gone = report["gone"]
    latest = max((s.last for s in gone), default=0.0)
    return sum(1 for s in gone if latest - s.last < 5) >= 3
def restart_dead_services(ctx: Context) -> Iterator[Patch]:
    if rebooting(ctx.report):
        return
    tried = ctx.project.meta.setdefault("restart_tried", [])
    for s in ctx.report["gone"]:
        if s.name in ctx.report["expected"] and s.name not in tried and s.last - s.first >= 10 and s.cmdline:
            ctx.agent.run(f"cd /; ({inventory.firmware_command(ctx.project.paths.rootfs, s.cmdline)}) </dev/null >/dev/null 2>&1 &", timeout_ms=8000)
            tried.append(s.name)
            ctx.project.save()
            yield "", f"restarted {s.name} (died after {s.last - s.first:.0f}s)", {}
PATCH_RULES = (device_open_spam, self_reboot_without_hardware, lan_ip_cleared, factory_mode_without_calibration)
ACTION_RULES = (restart_dead_services,)
def run(project: Project, agent: Agent, report: dict | None = None, serial: str | None = None) -> list[dict]:
    from .emu import Emu
    if report is None:
        from .audit import services_report
        report = services_report(project, agent)
    ctx = Context(project, agent, report, serial if serial is not None else Emu(project).serial_tail(4 << 20))
    have = {(p["kind"], str(p["data"].get("path") or p["data"].get("key"))) for p in project.patches()}
    applied = []
    for rule in PATCH_RULES:
        for kind, desc, data in rule(ctx):
            if (kind, str(data.get("path") or data.get("key"))) in have:
                continue
            applied.append(project.add_patch(kind, desc, data, source=f"repair:{rule.__name__}"))
            have.add((kind, str(data.get("path") or data.get("key"))))
            ok(f"fixed [{rule.__name__}] {desc}")
    if applied:
        ledger.sync_share(project)
        info(f"  {len(applied)} patches applied, take effect after reboot")
        return applied
    for rule in ACTION_RULES:
        for _kind, desc, _data in rule(ctx):
            info(f"  → {desc}")
    return applied
