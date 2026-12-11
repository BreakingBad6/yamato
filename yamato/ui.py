from __future__ import annotations
import os
import sys
_TTY = sys.stdout.isatty()
_NO_COLOR = bool(os.environ.get("NO_COLOR"))
def _c(code: str) -> str:
    return f"\033[{code}m" if _TTY and not _NO_COLOR else ""
GREEN, YELLOW, RED, CYAN, DIM, BOLD, OFF = _c("32"), _c("33"), _c("31"), _c("36"), _c("2"), _c("1"), _c("0")
def step(msg: str) -> None:
    print(f"{GREEN}==>{OFF} {msg}", flush=True)
def info(msg: str) -> None:
    print(msg, flush=True)
def ok(msg: str) -> None:
    print(f"  {GREEN}√{OFF} {msg}", flush=True)
def bad(msg: str) -> None:
    print(f"  {RED}×{OFF} {msg}", flush=True)
def item(msg: str) -> None:
    print(f"  {msg}", flush=True)
def kv(key: str, value: object) -> None:
    print(f"  {CYAN}{key:<14}{OFF} {value}", flush=True)
def dim(msg: str) -> str:
    return f"{DIM}{msg}{OFF}"
def bold(msg: str) -> str:
    return f"{BOLD}{msg}{OFF}"
def warn(msg: str) -> None:
    print(f"{YELLOW}[warn]{OFF} {msg}", file=sys.stderr, flush=True)
def error(msg: str) -> None:
    print(f"{RED}[err ]{OFF} {msg}", file=sys.stderr, flush=True)
def die(msg: str, code: int = 1) -> None:
    error(msg)
    raise SystemExit(code)
def table(rows: list[list[object]], header: list[str] | None = None) -> None:
    cells = [[str(c) for c in row] for row in rows]
    heads = [str(h) for h in header] if header else None
    ncol = len(heads) if heads else (len(cells[0]) if cells else 0)
    widths = [0] * ncol
    for row in (cells + ([heads] if heads else [])):
        for i, c in enumerate(row[:ncol]):
            widths[i] = max(widths[i], len(c))
    if heads:
        line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(heads))
        print(f"{BOLD}{line}{OFF}")
        print(DIM + "-" * (len(line)) + OFF)
    for row in cells:
        last = ncol - 1
        print("  ".join(c.ljust(widths[i]) if i != last else c for i, c in enumerate(row[:ncol])))
