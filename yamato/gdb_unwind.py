import re
import gdb
import gdb.unwinder
MAX_BACK = 0x2000
ADDIU_SP = 0x27BD0000
ADDIU_S8_SP = 0x27BE0000
SW_SP = 0xAFA00000
LUI_GP = 0x3C1C0000
MOVE_S8_SP = 0x03A0F021
MIPS_SAVED = (16, 17, 18, 19, 20, 21, 22, 23, 28, 30)
MIPS_NAMES = {**dict(zip(MIPS_SAVED, ("s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "gp", "s8"))), 29: "sp", 30: "s8", 31: "ra"}
PUSH = 0xE92D0000
POP_PC = 0x08BD8000
BX = 0x012FFF10
B = 0x0A000000
SUB_SP = 0xE24DD000
SUB_SP_FP = 0xE24BD000
ADD_SP_SP = 0xE28DD000
ADD_SP_FP = 0xE28BD000
ADD_FP_SP = 0xE28DB000
ADD_R7_SP = 0xE28D7000
MOV_FP_SP, MOV_R7_SP, MOV_SP_FP, MOV_SP_R7 = 0xE1A0B00D, 0xE1A0700D, 0xE1A0D00B, 0xE1A0D007
STR_LR_PRE = 0xE52DE000
STR_LR_SP = 0xE58DE000
VPUSH = (0xEC2D0A00, 0xED2D0B00)
ARM_SAVED = range(4, 12)
ARM_NAMES = {**{r: f"r{r}" for r in range(4, 12)}, 13: "sp", 14: "lr"}
_endians = {}
def _endian(arch):
    name = arch.name()
    if name not in _endians:
        _endians[name] = "little" if "little endian" in gdb.execute("show endian", to_string=True) else "big"
    return _endians[name]
def _word(addr, endian):
    return int.from_bytes(bytes(gdb.selected_inferior().read_memory(addr, 4)), endian)
def _words(start, end, endian):
    if end <= start:
        return []
    code = bytes(gdb.selected_inferior().read_memory(start, end - start))
    return [int.from_bytes(code[i:i + 4], endian) for i in range(0, len(code) - 3, 4)]
def _symbol_start(pc):
    text = gdb.execute(f"info symbol {pc:#x}", to_string=True).strip()
    m = re.match(r"^\S+ ([+-]) (\d+) in ", text)
    if m:
        return (pc - int(m.group(2)) if m.group(1) == "+" else pc + int(m.group(2))) & ~3
    return pc & ~3 if " in " in text else None
def _search_start(pc, endian, is_prologue, is_exit, padding, entry=None, delay_slot=1):
    base = (max(pc - MAX_BACK, 0) + 3) & ~3
    words = _words(base, pc, endian)
    for i in range(len(words) - 1, -1, -1):
        if entry is not None and entry(words[i]):
            return base + i * 4
        if not is_prologue(words[i]):
            continue
        j = i - 1
        while j >= 0 and padding(words[j]):
            j -= 1
        j -= delay_slot
        if j >= 0 and is_exit(words[j]):
            return base + i * 4
    return None
class _Unwinder(gdb.unwinder.Unwinder):
    _prefix: str
    _sp: int
    _callee_saved: tuple
    _names: dict
    _keep: dict = {}
    def __call__(self, pending_frame):
        arch = pending_frame.architecture()
        if not arch.name().startswith(self._prefix):
            return None
        try:
            return self._unwind(pending_frame, _endian(arch))
        except Exception:
            return None
    def _finish(self, pf, cfa, ra, regs):
        info = pf.create_unwind_info(gdb.unwinder.FrameId(cfa, ra))
        u32 = gdb.lookup_type("unsigned int")
        info.add_saved_register("pc", gdb.Value(ra).cast(u32))
        for reg in self._callee_saved:
            if reg not in regs:
                value = _try_register(pf, reg)
                if value is not None:
                    regs[reg] = value
        for reg, value in {**regs, self._sp: cfa}.items():
            value = gdb.Value(value).cast(u32)
            info.add_saved_register(reg, value)
            info.add_saved_register(self._names[reg], value)
        for name, reg in self._keep.items():
            try:
                info.add_saved_register(reg, pf.read_register(reg))
                info.add_saved_register(name, pf.read_register(name))
            except gdb.error:
                pass
        return info
def _sext(half):
    return half - 0x10000 if half & 0x8000 else half
def _mips_is_exit(inst):
    op = inst >> 26
    if op == 0:
        return inst & 0xFC1F07FF in (0x00000008, 0x00000009)
    if op in (2, 3):
        return True
    if op == 4:
        return inst & 0x03E00000 == 0 and inst & 0x001F0000 == 0
    return op == 1 and inst & 0x03E00000 == 0 and inst & 0x001F0000 == 0x00110000
def _mips_is_call(inst):
    return inst >> 26 == 3 or (inst >> 26 == 0 and inst & 0xFC1F07FF == 0x00000009) or (inst >> 26 == 1 and inst & 0xFC1F0000 == 0x04110000)
def _mips_is_return_address(addr, endian):
    return addr >= 8 and _mips_is_call(_word(addr - 8, endian))
def _mips_start(pc, endian):
    start = _symbol_start(pc)
    if start is not None:
        return start
    if not pc:
        return None
    def prologue(inst):
        return inst & 0xFFFF0000 == ADDIU_SP and 0x8000 <= inst & 0xFFFF <= 0xFFF8
    def entry(inst):
        return inst & 0xFFFF0000 == LUI_GP
    return _search_start(pc & ~3, endian, prologue, _mips_is_exit, lambda inst: inst == 0, entry)
def _mips_frame(start, pc, sp, endian, s8=None):
    frame = extra = fp = 0
    has_fp = False
    saved = {}
    words = _words(start, pc, endian)
    for inst in words:
        if inst & 0xFFFF0000 == ADDIU_SP:
            imm = _sext(inst & 0xFFFF)
            if frame == 0 and imm < 0:
                frame = -imm
            else:
                extra += imm
        elif inst & 0xFFE00000 == SW_SP:
            reg = inst >> 16 & 31
            if (reg == 31 or reg in MIPS_SAVED) and reg not in saved:
                saved[reg] = _sext(inst & 0xFFFF)
        elif inst == MOVE_S8_SP:
            fp, has_fp = 0, True
        elif inst & 0xFFFF0000 == ADDIU_S8_SP:
            fp, has_fp = _sext(inst & 0xFFFF), True
    if 31 not in saved:
        if any(_mips_is_call(inst) for inst in words):
            return None
        if frame == 0:
            return sp, sp, saved, {}
    own = lambda after: {30: after + fp} if has_fp else {}
    after = [sp - extra, sp]
    if has_fp and s8 is not None:
        after.insert(0, s8 - fp)
    if 31 not in saved:
        return after[0], after[0] + frame, saved, own(after[0])
    for base in after:
        if base + frame <= sp:
            continue
        try:
            if _mips_is_return_address(_word(base + saved[31], endian), endian):
                return base, base + frame, saved, own(base)
        except gdb.MemoryError:
            continue
    return None
class MipsO32(_Unwinder):
    _prefix = "mips:isa32"
    _sp = 29
    _callee_saved = MIPS_SAVED
    _names = MIPS_NAMES
    def __init__(self):
        super().__init__("yamato-mips-o32")
    def _unwind(self, pf, endian):
        pc, sp = pf.pc(), int(pf.read_register(29))
        start = _mips_start(pc, endian)
        if start is None:
            return None
        after, cfa, saved, _own = _mips_frame(start, pc, sp, endian, _try_register(pf, 30))
        if after is None:
            return None
        ra = _word(after + saved[31], endian) if 31 in saved else _try_register(pf, 31)
        if not ra:
            return None
        regs = {reg: _word(after + off, endian) for reg, off in saved.items() if reg != 31}
        caller = _mips_start(ra - 1, endian)
        if caller is not None:
            up = _mips_frame(caller, ra, cfa, endian, regs.get(30))
            if up is not None:
                for reg, value in up[3].items():
                    regs.setdefault(reg, value)
                if 31 in up[2]:
                    regs[31] = _word(up[0] + up[2][31], endian)
        return self._finish(pf, cfa, ra, regs)
def _imm12(inst):
    v = inst & 0xFF
    return (v >> ((inst >> 8 & 0xF) * 2) | v << (32 - (inst >> 8 & 0xF) * 2)) & 0xFFFFFFFF
def _arm_is_exit(inst):
    return inst & 0x0FFFFFF0 == BX or inst & 0x0FFF8000 == POP_PC or inst & 0x0F000000 == B
def _arm_is_call_or_jump(inst):
    return inst & 0x0E000000 == 0x0A000000 or _arm_is_exit(inst)
def _arm_is_call(inst):
    return inst & 0x0F000000 == 0x0B000000 or inst & 0xFE000000 == 0xFA000000 or inst & 0x0FFFFFF0 == 0x012FFF30
def _arm_is_return_address(addr, endian):
    return addr >= 4 and _arm_is_call(_word((addr & ~1) - 4, endian))
def _arm_start(pc, endian):
    start = _symbol_start(pc)
    if start is not None:
        return start
    if not pc:
        return None
    def prologue(inst):
        return inst & 0xFFFF0000 == PUSH and inst >> 14 & 1 or inst & 0xFFFFF000 == STR_LR_PRE
    def padding(inst):
        return inst in (0, 0xE320F000, 0xE1A00000)
    return _search_start(pc & ~3, endian, prologue, _arm_is_exit, padding, delay_slot=0)
def _arm_frame(start, pc, sp, endian, fp=None, r7=None):
    cur = base = 0
    fp_delta = r7_delta = None
    slots = {}
    in_prologue = True
    words = _words(start, pc, endian)
    for inst in words:
        high = inst & 0xFFFFF000
        if inst & 0xFFFF0000 == PUSH:
            regs = [r for r in range(16) if inst >> r & 1]
            cur -= 4 * len(regs)
            for i, r in enumerate(regs):
                if r == 14 or r in ARM_SAVED:
                    slots.setdefault(r, cur + 4 * i)
        elif high in (SUB_SP, STR_LR_PRE):
            cur -= _imm12(inst)
            if high == STR_LR_PRE:
                slots.setdefault(14, cur)
        elif high == ADD_SP_SP:
            cur += _imm12(inst)
        elif inst & 0xFF7F0F00 in VPUSH:
            cur -= inst & 0xFF
        elif high == ADD_FP_SP:
            fp_delta = cur + _imm12(inst)
        elif high == ADD_R7_SP:
            r7_delta = cur + _imm12(inst)
        elif high == STR_LR_SP:
            slots.setdefault(14, cur + _imm12(inst))
        elif inst == MOV_FP_SP:
            fp_delta = cur
        elif inst == MOV_R7_SP:
            r7_delta = cur
        elif inst == MOV_SP_FP and fp_delta is not None:
            cur = fp_delta
        elif inst == MOV_SP_R7 and r7_delta is not None:
            cur = r7_delta
        elif high == ADD_SP_FP and fp_delta is not None:
            cur = fp_delta + _imm12(inst)
        elif high == SUB_SP_FP and fp_delta is not None:
            cur = fp_delta - _imm12(inst)
        if in_prologue and _arm_is_call_or_jump(inst):
            in_prologue, base = False, cur
    if in_prologue:
        base = cur
    cfas = [sp - cur, sp - base]
    own = lambda cfa: {reg: cfa + delta for reg, delta in ((11, fp_delta), (7, r7_delta)) if delta is not None}
    if 14 not in slots:
        if any(_arm_is_call(inst) for inst in words):
            return None
        return cfas[0], slots, own(cfas[0])
    for reg, delta, value in ((11, fp_delta, fp), (7, r7_delta, r7)):
        if delta is not None and value is not None:
            cfas.insert(0, value - delta)
    for cfa in cfas:
        if cfa <= sp:
            continue
        try:
            if _arm_is_return_address(_word(cfa + slots[14], endian), endian):
                return cfa, slots, own(cfa)
        except gdb.MemoryError:
            continue
    return None
class Arm(_Unwinder):
    _prefix = "arm"
    _sp = 13
    _callee_saved = tuple(ARM_SAVED)
    _names = ARM_NAMES
    _keep = {"cpsr": 25}
    def __init__(self):
        super().__init__("yamato-arm")
    def _unwind(self, pf, endian):
        pc, sp = pf.pc(), int(pf.read_register(13))
        start = _arm_start(pc, endian)
        if start is None:
            return None
        cfa, slots, _own = _arm_frame(start, pc, sp, endian, _try_register(pf, 11), _try_register(pf, 7))
        if cfa is None:
            return None
        ra = _word(cfa + slots[14], endian) if 14 in slots else _try_register(pf, 14)
        if not ra:
            return None
        regs = {reg: _word(cfa + off, endian) for reg, off in slots.items() if reg != 14}
        caller = _arm_start(ra - 1, endian)
        if caller is not None:
            up = _arm_frame(caller, ra, cfa, endian, regs.get(11), regs.get(7))
            if up is not None:
                for reg, value in up[2].items():
                    regs.setdefault(reg, value)
                if 14 in up[1]:
                    regs[14] = _word(up[0] + up[1][14], endian)
        return self._finish(pf, cfa, ra, regs)
def _try_register(pf, reg):
    try:
        return int(pf.read_register(reg))
    except gdb.error:
        return None
for _u in (MipsO32(), Arm()):
    try:
        gdb.unwinder.register_unwinder(None, _u, replace=True)
    except TypeError:
        gdb.unwinder.register_unwinder(None, _u, True)
