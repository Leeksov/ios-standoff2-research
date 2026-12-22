"""Locate the Warden Rust module inside UnityFramework.

The C# side binds three exports (names disguised as NEON intrinsics); each is a single
`b <target>`:
    ____rdtsc   -> fingerprint (FP) main
    _vpmaxq_u8  -> challenge-response (CR) main
    _vceqzq_s8  -> wipe + free of the returned string
The module itself is the run of code without compact-unwind info (one folded
`__unwind_info` entry with encoding 0) that contains the FP main.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import arm  # noqa: E402

EXPORTS = (("fp", "____rdtsc"), ("cr", "_vpmaxq_u8"), ("wipe", "_vceqzq_s8"))


def entries(mo):
    """{'fp': {'export': name, 'stub': va, 'target': va}, ...}"""
    syms = mo.symbols
    out = {}
    for role, name in EXPORTS:
        va = syms.get(name)
        if va is None:
            raise RuntimeError("export %s not found" % name)
        w = mo.u32(va)
        t = arm.b_target(w, va)
        out[role] = dict(export=name, stub=va, target=t if t is not None else va)
    return out


def warden_range(mo):
    e = entries(mo)
    r = mo.no_unwind_run(e["fp"]["target"])
    if r is None:
        raise RuntimeError("FP main is not inside a no-unwind run; cannot bound the Warden module")
    return r
