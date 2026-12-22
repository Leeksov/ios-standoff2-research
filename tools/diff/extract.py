#!/usr/bin/env python3
"""Per-build extraction for Warden, without IDA.

    python3 tools/diff/extract.py --framework path/to/UnityFramework [--app path/to/Standoff2.app] --tag 1.2.0
    python3 tools/diff/extract.py --ipa path/to/Standoff2.ipa --tag 1.2.1

Writes data/build/<tag>.json (anchors, constants, emulator hook addresses) and
data/maps/<tag>-{funcs,jobs,strings,svc}.json. An existing build JSON is merged: values
that only the emulator can produce (e.g. the job-24 blacklist) are kept unless
--overwrite is given.
"""
import argparse
import collections
import datetime
import json
import os
import plistlib
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(HERE, "..", "common"))
sys.path.insert(0, os.path.join(HERE, "..", "svc"))
sys.path.insert(0, os.path.join(HERE, "..", "strings"))
from macho import MachO, sha256_file  # noqa: E402
import anchors as A  # noqa: E402
import wcrypto  # noqa: E402

CATALOG = os.path.join(HERE, "catalog.json")


def log(*a):
    print(*a, file=sys.stderr)


def h(v):
    return hex(v) if isinstance(v, int) else v


def read_plist(path):
    with open(path, "rb") as f:
        return plistlib.load(f)


def app_info(app):
    if not app:
        return {}
    p = os.path.join(app, "Info.plist")
    if not os.path.exists(p):
        return {}
    pl = read_plist(p)
    return dict(bundle_id=pl.get("CFBundleIdentifier"), version=pl.get("CFBundleShortVersionString"),
                build=pl.get("CFBundleVersion"), executable=pl.get("CFBundleExecutable"),
                min_os=pl.get("MinimumOSVersion"))


def match_jobs(jobs, ref_jobs, catalog):
    """Assign catalogue roles: same masked hash > same needle > same index with size within 25 %."""
    by_hash = {j["hash"]: j for j in ref_jobs}
    by_needle = {j.get("needle"): j for j in ref_jobs if j.get("needle")}
    by_idx = {j["idx"]: j for j in ref_jobs}
    used = set()
    for j in jobs:
        r = None
        how = None
        if j["hash"] in by_hash and by_hash[j["hash"]]["idx"] not in used:
            r, how = by_hash[j["hash"]], "hash"
        elif j.get("needle") and j["needle"] in by_needle:
            r, how = by_needle[j["needle"]], "needle"
        else:
            c = by_idx.get(j["idx"])
            if c and c["idx"] not in used and abs(c["size"] - j["size"]) <= 0.25 * max(c["size"], 1):
                r, how = c, "index+size"
        if r is not None:
            used.add(r["idx"])
            cat = catalog["jobs"].get(str(r["idx"]), {})
            j["ref_idx"] = r["idx"]
            j["match"] = how
            for k in ("role", "tag", "fp", "cr", "desc"):
                if k in cat:
                    j[k] = cat[k]
    return jobs


def extract(framework, app=None, tag=None, data_dir=None, do_strings=True, do_svc=True, dyn_svc=None,
            blacklist=None, overwrite=False, version=None, build=None):
    t0 = time.time()
    mo = MachO(framework)
    mod = A.Module(mo)
    info = app_info(app)
    catalog = json.load(open(CATALOG))
    out = collections.OrderedDict()
    out["tag"] = tag
    out["generated"] = datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
    out["app"] = dict(info, version=version or info.get("version"), build=build or info.get("build"))
    out["framework"] = dict(sha256=sha256_file(framework), size=os.path.getsize(framework), uuid=mo.uuid,
                            min_os=mo.min_os, cryptid=mo.cryptid, install_name=mo.id_dylib)
    if app and info.get("executable"):
        exe = os.path.join(app, info["executable"])
        if os.path.exists(exe):
            out["app"]["executable_sha256"] = sha256_file(exe)
        d3 = os.path.join(app, "Data", "data.unity3d")
        if os.path.exists(d3):
            out["app"]["data_unity3d_sha256"] = sha256_file(d3)
    # exports / range
    out["exports"] = {k: dict(export=v["export"], stub=h(v["stub"]), target=h(v["target"])) for k, v in mod.entries.items()}
    out["warden"] = dict(range=[h(mod.lo), h(mod.hi)], size=h(mod.hi - mod.lo),
                         how="no-unwind run (__unwind_info encoding 0) containing the FP main")
    # pool + vtables
    pool = A.find_pool(mod)
    vt_base, vts = A.find_vtables(mod, pool)
    mod.add_starts([int(v["call"], 16) for v in vts] + [int(v["drop"], 16) for v in vts])
    fp, cr = mod.entries["fp"]["target"], mod.entries["cr"]["target"]
    mains = {"fp": (fp, mod.func_end(fp)), "cr": (cr, mod.func_end(cr))}
    users = A.submits_by_main(mod, pool, vt_base, mains)
    out["pool"] = dict(submit=h(pool["submit"]), recv=h(pool["recv"]), empty_tag=pool["empty_tag"],
                       submit_sites=len(pool["submit_sites"]))
    # code delta vs the 0.38.0-era build
    ref = catalog["ref_0380"]
    deltas = dict(fp_main=fp - int(ref["fp_main"], 16), cr_main=cr - int(ref["cr_main"], 16),
                  pool_submit=pool["submit"] - int(ref["pool_submit"], 16), pool_recv=pool["recv"] - int(ref["pool_recv"], 16))
    uniq = set(deltas.values())
    out["reference_0380"] = dict(name=ref["name"], delta=h(list(uniq)[0]) if len(uniq) == 1 else None,
                                 consistent=len(uniq) == 1, deltas={k: h(v) for k, v in deltas.items()})
    # recv loops / jump tables
    loops = A.recv_loops(mod, pool["recv_sites"])
    for name, (lo, hi) in mains.items():
        fi = mod.func_info(lo)
        fi["submits"] = users[name]
        for l in loops:
            if lo <= int(l["site"], 16) < hi:
                fi["recv"] = l
        out.setdefault("mains", {})[name] = fi
    # jobs
    jobs = []
    for v in vts:
        f = int(v["call"], 16)
        fi = mod.func_info(f)
        j = collections.OrderedDict(idx=v["idx"], vtable=v["vtable"], call=v["call"], drop=v["drop"],
                                    data_size=v["size"], data_align=v["align"], size=fi["size"], hash=fi["hash"],
                                    nsvc=fi["nsvc"], ncalls=fi["ncalls"],
                                    used_by=[m for m in ("fp", "cr") if v["idx"] in users[m]])
        sc = A.find_needle_scans(mod, f) if fi["size"] > 0x100 else []
        if sc:
            j["needle"] = sc[0]["needle"]
            j["scan"] = sc
        jobs.append(j)
    ref_path = os.path.join(data_dir, "build", catalog["reference_tag"] + ".json")
    ref_jobs = None
    if os.path.exists(ref_path) and tag != catalog["reference_tag"]:
        ref_jobs = json.load(open(ref_path)).get("jobs")
    if ref_jobs is None:  # this is the reference build (or it is not extracted yet): index = role
        ref_jobs = [dict(j) for j in jobs]
    match_jobs(jobs, ref_jobs, catalog)
    out["vtables"] = dict(base=h(vt_base), count=len(vts), stride=32)
    out["jobs"] = jobs
    # crypto
    log("crypto ...")
    c = wcrypto.locate_aes(mo, mod.lo, mod.hi)
    c["v1"] = wcrypto.locate_v1(mod.insns)
    c["u64"] = wcrypto.locate_u64(mod.insns)
    c["fnv"] = wcrypto.locate_fnv(mod.insns)
    out["crypto"] = c
    # imports used by Warden
    stubs = mo.stubs
    used = collections.Counter()
    for site, t in mod.bl_sites():
        if t in stubs:
            used[stubs[t]] += 1
    out["imports"] = {n: dict(stub=h(mo.stub_by_name(n)), calls=k) for n, k in sorted(used.items())}
    got = mo.got_names()
    envg = [a for a, n in got.items() if n == "_environ"]
    # anti-tamper sites
    traps = A.find_traps(mod)
    hooks = A.find_hook_checks(mod)
    roles_by_call = {j["call"]: j.get("role", "idx%d" % j["idx"]) for j in jobs}
    out["anti_tamper"] = dict(
        traps=len(traps), traps_by_func=dict(collections.Counter(roles_by_call.get(t["func"], t["func"]) for t in traps)),
        hook_checks=len(hooks), hook_checks_by_api=dict(collections.Counter(hk["api"] for hk in hooks).most_common()),
        hook_checks_by_func=dict(collections.Counter(roles_by_call.get(hk["func"], hk["func"]) for hk in hooks)),
        map="maps/%s-antitamper.json" % tag)
    anti_tamper_map = dict(traps=traps, hook_checks=hooks)
    # emulator hook data
    tlv = A.find_tlv(mo)
    out["emu"] = dict(
        tlv=tlv,
        realpath_stub=h(mo.stub_by_name("_realpath$DARWIN_EXTSN") or mo.stub_by_name("_realpath")),
        environ_got=h(envg[0]) if envg else None,
        recv_counters={l["ret"]: l.get("counter_reg") for l in loops},
        scans=[dict(s, job=j["idx"], role=j.get("role")) for j in jobs for s in j.get("scan", [])],
        roles={j["role"]: j["call"] for j in jobs if j.get("role")},
    )
    # svc
    maps_dir = os.path.join(data_dir, "maps")
    os.makedirs(maps_dir, exist_ok=True)
    os.makedirs(os.path.join(data_dir, "build"), exist_ok=True)
    if do_svc:
        log("svc ...")
        import svc_scan
        sc = svc_scan.SvcScanner(mo, (mod.lo, mod.hi))
        rows = sc.scan(svc_scan.load_dyn(dyn_svc) if dyn_svc else None, log=log)
        by = collections.Counter("%s %s" % (r["final"], r["name"]) for r in rows)
        out["svc"] = dict(count=len(rows), unresolved=[r["addr"] for r in rows if not r["final"]],
                          by_number=dict(sorted(by.items(), key=lambda x: -x[1])),
                          map="maps/%s-svc.json" % tag)
        json.dump(rows, open(os.path.join(maps_dir, "%s-svc.json" % tag), "w"), indent=1)
    # strings
    if do_strings:
        log("strings ...")
        import strdec
        sd = strdec.StringDecoder(mo, (mod.lo, mod.hi), log=log)
        hr = sd.emulate("helper")
        mr = sd.emulate("malloc")
        ents, stats = strdec.StringDecoder.build(hr, mr)
        summ = strdec.summarize(ents)
        import re
        vers = [s_["text"] for s_ in summ["strings"] if re.match(r"^\d+\.\d+\.\d+$", s_["text"])]
        out["warden_version"] = vers[0] if vers else None
        out["strings"] = dict(helpers=len(sd.helpers), helper_sites=sum(len(v) for v in sd.helpers.values()),
                              sites=summ["sites"], unique_real=summ["unique_real"], unique_decoys=summ["unique_decoys"],
                              real=[s["text"] for s in summ["strings"]], map="maps/%s-strings.json" % tag)
        json.dump(dict(summary=summ, sites=ents), open(os.path.join(maps_dir, "%s-strings.json" % tag), "w"), indent=1)
    # function map
    funcs = [mod.func_info(f) for f in mod.starts()]
    out["functions"] = dict(count=len(funcs), map="maps/%s-funcs.json" % tag)
    json.dump(funcs, open(os.path.join(maps_dir, "%s-funcs.json" % tag), "w"), indent=0)
    json.dump(anti_tamper_map, open(os.path.join(maps_dir, "%s-antitamper.json" % tag), "w"), indent=0)
    json.dump(dict(vtables=out["vtables"], jobs=jobs, recv={k: v.get("recv") for k, v in out["mains"].items()}),
              open(os.path.join(maps_dir, "%s-jobs.json" % tag), "w"), indent=1)
    # blacklist (emulator-produced) + merge
    path = os.path.join(data_dir, "build", "%s.json" % tag)
    old = json.load(open(path)) if os.path.exists(path) and not overwrite else {}
    if blacklist:
        bl = json.load(open(blacklist))
        bl = [x[0] if isinstance(x, list) else x for x in bl]
        out["job24_blacklist"] = dict(entries=bl, count=len(bl), source=os.path.basename(blacklist))
    for k, v in old.items():
        if k not in out:
            out[k] = v
    out["elapsed_s"] = round(time.time() - t0, 1)
    json.dump(out, open(path, "w"), indent=1)
    log("wrote %s (%.1fs)" % (path, time.time() - t0))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--framework", help="UnityFramework binary")
    ap.add_argument("--app", help="Standoff2.app directory (Info.plist, executable, Data/)")
    ap.add_argument("--ipa", help="take UnityFramework + app files from an .ipa (extracted to a temp dir)")
    ap.add_argument("--tag", required=True, help="build tag, e.g. 1.2.0")
    ap.add_argument("--version")
    ap.add_argument("--build")
    ap.add_argument("--data-dir", default=os.path.join(ROOT, "data"))
    ap.add_argument("--no-strings", action="store_true")
    ap.add_argument("--no-svc", action="store_true")
    ap.add_argument("--dyn-svc", help="emulator svc log ('<addr> SYS_name' lines)")
    ap.add_argument("--blacklist", help="job-24 blacklist dumped by tools/emu/warden_emu.py (JSON list)")
    ap.add_argument("--overwrite", action="store_true", help="do not merge with an existing build JSON")
    a = ap.parse_args()
    tmp = None
    fw, app = a.framework, a.app
    if a.ipa:
        import fetch  # noqa: E402
        tmp = tempfile.mkdtemp(prefix="warden-ipa-")
        r = fetch.fetch(a.ipa, tmp, data=True)
        fw = fw or r["framework"]
        app = app or r["app"]
    if not fw and app:
        cand = os.path.join(app, "Frameworks", "UnityFramework.framework", "UnityFramework")
        if os.path.exists(cand):
            fw = cand
    if not fw:
        ap.error("need --framework, --app or --ipa")
    try:
        r = extract(fw, app, a.tag, a.data_dir, not a.no_strings, not a.no_svc, a.dyn_svc, a.blacklist, a.overwrite,
                    a.version, a.build)
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    print(json.dumps(dict(tag=r["tag"], app=r["app"].get("version"), delta=r["reference_0380"]["delta"],
                          jobs=len(r["jobs"]), svc=r.get("svc", {}).get("count"),
                          strings=r.get("strings", {}).get("unique_real")), indent=None))


if __name__ == "__main__":
    main()
