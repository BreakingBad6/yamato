from __future__ import annotations
from functools import cache
@cache
def core():
    try:
        from yamato import _core
    except ImportError as e:
        from .ui import die
        die(f"native extension yamato._core unavailable ({e}). reinstall from the source tree:\n  source rust-env.sh && maturin develop --release")
    return _core
