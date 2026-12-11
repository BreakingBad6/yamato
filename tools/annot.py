#!/usr/bin/env python3
from __future__ import annotations
import argparse
import bisect
import glob
import os
import re
import struct
import subprocess
import sys
from collections.abc import Iterator
SHT_REL, SHT_NOBITS, SHT_DYNSYM = 9, 8, 11
SHF_ALLOC, SHF_EXECINSTR = 2, 4
EM_MIPS, EM_ARM = 8, 40
CALLER_SAVED = set("at v0 v1 a0 a1 a2 a3 t0 t1 t2 t3 t4 t5 t6 t7 t8 t9 ra".split())
SOURCE_FIRST = {
    "sw", "sb", "sh", "swl", "swr", "beq", "bne", "beqz", "bnez", "bgez", "bltz", "blez", "bgtz",
    "lz", "sdl", "sdr", "sd", "sq", "swc1", "sdc1", "movz", "movn", "ll", "sc",
}
TRIPLETS = {
    (EM_MIPS, True): "mipsel-linux-musl",
    (EM_MIPS, False): "mips-linux-musl",
    (EM_ARM, True): "arm-linux-musleabi",
    (EM_ARM, False): "arm-linux-musleabi",
}
class Elf:
    def __init__(self, path: str):
        self.path = path
        with open(path, "rb") as f:
            d = self.data = f.read()
        if d[:4] != b"\x7fELF":
            raise SystemExit(f"{path} is not an ELF file")
        if d[4] != 1:
            raise SystemExit(f"{path} is not 32-bit")
        self.le = d[5] == 1
        fmt = "<" if self.le else ">"
        (
            self.e_type,
            self.e_machine,
            _ver,
            self.e_entry,
            _phoff,
            shoff,
            _flags,
            _ehsize,
            _phentsize,
            _phnum,
            shentsize,
            shnum,
            shstrndx,
        ) = struct.unpack_from(fmt + "HHIIIIIHHHHHH", d, 16)
        self.sections: list[dict] = []
        for i in range(shnum):
            name, typ, flags, addr, offset, size, link, info, _align, entsize = struct.unpack_from(
                fmt + "10I", d, shoff + i * shentsize
            )
            self.sections.append(
                {"name_off": name, "type": typ, "flags": flags, "addr": addr, "offset": offset, "size": size, "link": link, "info": info}
            )
        for s in self.sections:
            s["name"] = self.cstr(self.sections[shstrndx]["offset"] + s["name_off"]) if shstrndx < shnum else ""
        self.arch = "mips" if self.e_machine == EM_MIPS else "arm" if self.e_machine == EM_ARM else None
        self.dynsym: list[tuple[str, int, int, int]] = []
        for s in self.sections:
            if s["type"] == SHT_DYNSYM:
                strtab = self.sections[s["link"]]
                for i in range(s["size"] // 16):
                    name, value, size, info, _other, _shndx = struct.unpack_from(fmt + "IIIBBH", d, s["offset"] + i * 16)
                    self.dynsym.append((self.cstr(strtab["offset"] + name), value, size, info & 0xF))
        self.rel: dict[int, int] = {}
        for s in self.sections:
            if s["type"] == SHT_REL:
                for i in range(s["size"] // 8):
                    off, info = struct.unpack_from(fmt + "II", d, s["offset"] + i * 8)
                    if info >> 8:
                        self.rel[off] = info >> 8
        self.stubs: dict[int, str] = {}
        for s in self.sections:
            if s["name"] == ".MIPS.stubs":
                for a in range(s["addr"] + 8, s["addr"] + s["size"], 16):
                    if self.u32(a) == 0x0320F809:
                        idx = self.u32(a + 4) & 0xFFFF
                        if idx < len(self.dynsym):
                            self.stubs[a - 8] = self.dynsym[idx][0]
        self.sorted = sorted((v, n, sz, t) for n, v, sz, t in self.dynsym if v)
        self.starts = [x[0] for x in self.sorted]
        ro = [s for s in self.sections if s["name"] == ".rodata"]
        self.anchor = ro[0]["addr"] if ro else None
        self._gp: int | None = None
    def module_gp(self) -> int | None:
        if self._gp is None:
            for s in self.sections:
                if s["name"] == ".reginfo" and s["size"] >= 24 and self.u32(s["addr"] + 20):
                    self._gp = self.u32(s["addr"] + 20)
            if self._gp is None:
                for _n, v, _sz, t in self.dynsym:
                    w0, w1, w2 = self.u32(v), self.u32(v + 4), self.u32(v + 8)
                    if t == 2 and v and w0 & 0xFFFF0000 == 0x3C1C0000 and w1 & 0xFFFF0000 == 0x279C0000 and w2 == 0x0399E021:
                        y = w1 & 0xFFFF
                        self._gp = (v + ((w0 & 0xFFFF) << 16) + (y - 0x10000 if y > 0x7FFF else y)) & 0xFFFFFFFF
                        break
        return self._gp
    def cstr(self, off: int, limit: int = 4096) -> str:
        end = self.data.find(b"\0", off, off + limit)
        return self.data[off : end if end >= 0 else off + limit].decode("utf-8", "replace")
    def section_of(self, addr: int) -> dict | None:
        for s in self.sections:
            if s["flags"] & SHF_ALLOC and s["addr"] <= addr < s["addr"] + s["size"]:
                return s
        return None
    def u32(self, addr: int) -> int:
        s = self.section_of(addr)
        if s is None or s["type"] == SHT_NOBITS:
            return 0
        return struct.unpack_from("<I" if self.le else ">I", self.data, s["offset"] + addr - s["addr"])[0]
    def string_at(self, addr: int) -> str | None:
        s = self.section_of(addr)
        if s is None or s["flags"] & SHF_EXECINSTR or s["type"] == SHT_NOBITS:
            return None
        off = s["offset"] + addr - s["addr"]
        raw = self.data[off : off + 200]
        end = raw.find(b"\0")
        if end < 1 or any((c < 0x20 or c > 0x7E) and c not in (9, 10, 13) for c in raw[:end]):
            return None
        return raw[:end].decode("ascii").replace("\n", "\\n").replace("\t", "\\t")
    def label(self, addr: int) -> str:
        i = bisect.bisect_right(self.starts, addr) - 1
        if i >= 0:
            v, name, size, typ = self.sorted[i]
            if addr == v:
                return name
            if size and v <= addr < v + size:
                return name if typ != 2 else f"{name}+0x{addr - v:x}"
            sec = self.section_of(addr)
            if sec is not None and sec["flags"] & SHF_EXECINSTR and addr - v < 0x4000:
                return f"{name}+0x{addr - v:x}"
        s = self.section_of(addr)
        return f"{s['name']}+0x{addr - s['addr']:x}" if s else f"0x{addr:x}"
    def resolve(self, slot: int) -> tuple[str, str, int] | None:
        idx = self.rel.get(slot)
        if idx is not None and idx < len(self.dynsym):
            name, value, _size, typ = self.dynsym[idx]
            return ("func" if typ == 2 else "data", name, value)
        v = self.u32(slot)
        if v in self.stubs:
            return "func", self.stubs[v], v
        sec = self.section_of(v)
        kind = "data" if sec is not None and not sec["flags"] & SHF_EXECINSTR else "func"
        return kind, self.label(v), v
def find_objdump(elf: Elf) -> str:
    if os.environ.get("OBJDUMP"):
        return os.environ["OBJDUMP"]
    trip = TRIPLETS.get((elf.e_machine, elf.le))
    for base in (os.path.join(os.environ.get("HOME", ""), "yamato-data", "toolchains"), "/opt"):
        if trip:
            for p in glob.glob(os.path.join(base, trip, "bin", f"{trip}-objdump")):
                return p
    return "objdump"
class Annotator:
    LINE = re.compile(r"^\s*([0-9a-f]+):\s*(?:(?:[0-9a-f]{2} ){1,4}|[0-9a-f]{8})?\s*(\S+)\s*(.*)$")
    FUNC = re.compile(r"^([0-9a-f]+) <([^>]+)>:$")
    MEM = re.compile(r"^(-?(?:0x[0-9a-f]+|\d+))?\((\w+)\)$")
    def __init__(self, elf: Elf):
        self.elf = elf
        self.known: dict[str, int] = {}
        self.funcs: dict[str, str] = {}
        self.gp: int | None = None
        self.func = ""
    def note(self, addr: int) -> str | None:
        s = self.elf.string_at(addr)
        if s is not None:
            return '"' + s[:100].replace("\\", "\\\\") + ('"' if len(s) <= 100 else '"…')
        sec = self.elf.section_of(addr)
        if sec is None:
            return None
        return ("→ " if sec["flags"] & SHF_EXECINSTR else "&") + self.elf.label(addr)
    @staticmethod
    def imm(text: str) -> int:
        v = int(text, 0)
        return v - 0x10000 if v > 0x7FFF else v
    def forget(self, *regs: str) -> None:
        for r in regs:
            self.known.pop(r, None)
            self.funcs.pop(r, None)
    def step(self, addr: int, mn: str, ops: str) -> str | None:
        reg = [x.strip() for x in ops.split(",")] if ops else []
        dst = reg[0] if reg else ""
        comment = None
        if mn == "addu" and len(reg) == 3 and reg[1] == "gp" and reg[2] == "t9":
            base = self.known.get("gp")
            self.gp = (base + addr - 8) & 0xFFFFFFFF if base is not None else self.elf.module_gp()
            self.forget("gp")
        elif mn in ("addiu", "addi") and len(reg) == 3 and reg[1] in self.known:
            v = (self.known[reg[1]] + self.imm(reg[2])) & 0xFFFFFFFF
            self.forget(dst)
            self.known[dst] = v
            if dst != "gp" and v >= 0x1000:
                comment = self.note(v)
        elif mn == "lui" and len(reg) == 2:
            self.forget(dst)
            self.known[dst] = (self.imm(reg[1]) << 16) & 0xFFFFFFFF
        elif mn in ("lw", "lbu", "lb", "lh", "lhu") and len(reg) == 2:
            m = self.MEM.match(reg[1])
            r = None
            if m and m.group(2) == "gp" and self.gp is not None:
                r = self.elf.resolve((self.gp + self.imm(m.group(1) or "0")) & 0xFFFFFFFF)
            self.forget(dst)
            if r:
                kind, name, value = r
                if kind == "func":
                    self.funcs[dst] = name
                    comment = name
                else:
                    self.known[dst] = value
                    if value != self.elf.anchor:
                        comment = "&" + name
        elif mn == "move" and len(reg) == 2:
            self.forget(dst)
            if reg[1] in self.known:
                self.known[dst] = self.known[reg[1]]
        elif mn in ("jalr", "jr") and reg:
            if reg[-1] in self.funcs:
                comment = self.funcs[reg[-1]] + (" (tail call)" if mn == "jr" else "")
            self.forget(*CALLER_SAVED)
        elif mn in ("jal", "bal", "j"):
            self.forget(*CALLER_SAVED)
        elif dst and mn not in SOURCE_FIRST:
            self.forget(dst)
        return comment
    def parse(self, text: str) -> Iterator[tuple[int, str, str, str, str | None]]:
        rows: list[tuple[int, str, str, str]] = []
        for line in text.splitlines():
            m = self.FUNC.match(line)
            if m:
                self.func = m.group(2)
                self.gp = self.elf.module_gp()
                self.known.clear()
                self.funcs.clear()
                continue
            m = self.LINE.match(line)
            if m:
                rows.append((int(m.group(1), 16), self.func, m.group(2), m.group(3).strip()))
        pending = None
        for addr, func, mn, ops in rows:
            if (mn[0] == "b" and mn != "break") or mn in ("j", "jal", "jalr", "jr"):
                pending = (addr, func, mn, ops)
                continue
            c_slot = self.step(addr, mn, ops)
            if pending:
                paddr, pfunc, pmn, pops = pending
                pending = None
                yield paddr, pfunc, pmn, pops, self.step(paddr, pmn, pops)
            yield addr, func, mn, ops, c_slot
        if pending:
            paddr, pfunc, pmn, pops = pending
            yield paddr, pfunc, pmn, pops, self.step(paddr, pmn, pops)
    def run(self, start: int | None = None, stop: int | None = None) -> Iterator[tuple[int, str, str, str, str | None]]:
        cmd = [find_objdump(self.elf), "-d", "--no-show-raw-insn"]
        if self.elf.arch == "mips":
            cmd += ["-M", "reg-names=o32"]
        if start is not None:
            cmd.append(f"--start-address=0x{start:x}")
        if stop is not None:
            cmd.append(f"--stop-address=0x{stop:x}")
        res = subprocess.run(cmd + [self.elf.path], capture_output=True, text=True, errors="replace")
        if res.returncode != 0:
            raise SystemExit(res.stderr.strip() or f"objdump exit {res.returncode}")
        yield from self.parse(res.stdout)
def find_range(elf: Elf, want: str) -> tuple[int, int]:
    if re.fullmatch(r"(0x)?[0-9a-fA-F]+", want):
        addr = int(want, 0)
    else:
        hits = [(v, sz) for n, v, sz, _t in elf.dynsym if n == want] or [
            (v, sz) for n, v, sz, _t in elf.dynsym if want in n
        ]
        if not hits:
            raise SystemExit(f"no symbol named '{want}'")
        addr, size = hits[0]
        if size:
            return addr, addr + size
    i = bisect.bisect_right(elf.starts, addr)
    return addr, min(elf.starts[i] if i < len(elf.starts) else addr + 0x200, addr + 0x4000)
def main() -> int:
    ap = argparse.ArgumentParser(description="annotate the disassembly of a firmware binary: which function is called, which string is referenced")
    ap.add_argument("elf")
    ap.add_argument("target", nargs="?", help="function name or address")
    ap.add_argument("size", nargs="?", help="how many bytes from the address")
    ap.add_argument("--find", metavar="KEYWORD", help="who references a string containing it")
    ap.add_argument("--list", metavar="REGEX", help="list symbols matching a regex")
    ap.add_argument("--brief", action="store_true", help="only lines with annotations")
    a = ap.parse_args()
    elf = Elf(a.elf)
    if elf.arch is None:
        raise SystemExit(f"unknown arch: e_machine={elf.e_machine}")
    if a.list:
        rx = re.compile(a.list)
        for n, v, sz, t in sorted(elf.dynsym, key=lambda x: x[1]):
            if v and rx.search(n):
                print(f"{v:08x} {sz:6d} {'FUNC' if t == 2 else 'OBJ ' if t == 1 else '    '} {n}")
        return 0
    ann = Annotator(elf)
    if a.find:
        for addr, func, _mn, _ops, c in ann.run():
            if c and c.startswith('"') and a.find in c:
                print(f"{addr:06x} <{func}>  {c}")
        return 0
    if not a.target:
        print(f"{a.elf}: {elf.arch} {'little' if elf.le else 'big'} endian, {len(elf.dynsym)} dynamic symbols")
        return 0
    if a.size and re.fullmatch(r"(0x)?[0-9a-fA-F]+", a.target):
        start = int(a.target, 0)
        stop = start + int(a.size, 0)
    else:
        start, stop = find_range(elf, a.target)
    for addr, func, mn, ops, c in ann.run(start, stop):
        if c or not a.brief:
            print(f"{addr:06x} <{func}>  {mn:<9s}{ops:<36s}{'; ' + c if c else ''}")
    return 0
if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(0)
