#!/usr/bin/env python3
"""Print the Warden anchors of a UnityFramework as JSON (fast: no string or SVC pass).

    python3 tools/diff/dump_anchors.py --framework path/to/UnityFramework [--jobs] [--recv]

Exports and their targets, the Warden range, pool submit/recv, job vtables, recv loops and
jump tables, crypto constants and the __cstring needle scans. tools/diff/extract.py writes
the same data (plus strings, SVCs and maps) to data/build/<tag>.json.
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "common"))
from macho import MachO  # noqa: E402
import anchors as A  # noqa: E402
import wcrypto  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--framework", required=True)
    ap.add_argument("--jobs", action="store_true", help="include the per-job table")
    ap.add_argument("--recv", action="store_true", help="include recv cases")
    a = ap.parse_args()
    mo = MachO(a.framework)
    mod = A.Module(mo)
    pool = A.find_pool(mod)
    base, vts = A.find_vtables(mod, pool)
    mod.add_starts([int(v["call"], 16) for v in vts])
    out = dict(exports={k: {kk: hex(vv) if isinstance(vv, int) else vv for kk, vv in v.items()} for k, v in mod.entries.items()},
               warden_range=[hex(mod.lo), hex(mod.hi)],
               pool=dict(submit=hex(pool["submit"]), recv=hex(pool["recv"]), empty_tag=pool["empty_tag"]),
               vtables=dict(base=hex(base), count=len(vts)))
    loops = A.recv_loops(mod, pool["recv_sites"])
    out["recv"] = [{k: v for k, v in l.items() if a.recv or k != "cases"} for l in loops]
    c = wcrypto.locate_aes(mo, mod.lo, mod.hi)
    c["v1"] = wcrypto.locate_v1(mod.insns)
    c["u64"] = wcrypto.locate_u64(mod.insns)
    c["fnv"] = wcrypto.locate_fnv(mod.insns)
    out["crypto"] = c
    out["needles"] = [dict(job=v["idx"], **s) for v in vts for s in A.find_needle_scans(mod, int(v["call"], 16))]
    if a.jobs:
        out["jobs"] = [dict(idx=v["idx"], call=v["call"], **{k: x for k, x in mod.func_info(int(v["call"], 16)).items() if k != "addr"}) for v in vts]
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
