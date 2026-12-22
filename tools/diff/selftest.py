#!/usr/bin/env python3
"""Regression test against build 1.2.0 (183190.2).

    python3 tools/diff/selftest.py --framework path/to/UnityFramework [--app path/to/Standoff2.app]
                                   [--quick] [--emu [--rootfs ~/rootfs/ios]]

Runs tools/diff/extract.py into a temporary data dir (the repository data/ is not touched)
and checks the values established by hand: code delta 0x4A533C vs the 0.38.0-era addresses,
exports, pool, 26 vtables at 0xb39eb00, recv jump tables, AES key/IV at 0x9ed9de0/0x9ed9e70,
V1/u64/FNV constants, the three needles, 232 SVCs equal to data/svc_numbers.json, the string
pass, and crypto vectors taken from an emulated report. --app adds the D.D and C.D hashes;
--emu runs an FP emulation through tools/emu/warden_emu.py and checks the decoded report.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(HERE, "..", "common"))
sys.path.insert(0, os.path.join(HERE, "..", "hash"))
import wcrypto  # noqa: E402

EXPECT = {
    "exports.fp.target": "0x2cb1bb4", "exports.cr.target": "0x2cf3414",
    "reference_0380.delta": "0x4a533c", "reference_0380.consistent": True,
    "pool.submit": "0x2b50848", "pool.recv": "0x2cb12c0", "pool.empty_tag": 0x17,
    "vtables.base": "0xb39eb00", "vtables.count": 26,
    "mains.fp.size": 0x41860,
    "mains.fp.recv.table": "0x9ece784", "mains.fp.recv.ncases": 21, "mains.fp.recv.counter_reg": "x25",
    "mains.cr.recv.table": "0x9ece908", "mains.cr.recv.ncases": 22, "mains.cr.recv.counter_reg": "x28",
    "crypto.aes_key_va": "0x9ed9de0", "crypto.aes_iv_va": "0x9ed9e70",
    "crypto.aes_key": "09377970cd99f0e5e1056944fe0bbcd1a9a1dd3e21bf04e347cc83cfb9bd186a",
    "crypto.aes_iv": "8765f83a8f2f48c2f6f94149c08f39d5",
    "crypto.v1.init": "0xa4", "crypto.v1.k1": "0x5f", "crypto.v1.k2": "0xb0", "crypto.v1.k3": "0x29",
    "crypto.u64.mask": "0x23fe0d2357ecf7a2", "crypto.u64.ror": 22,
    "crypto.fnv.basis": "0x34713134b27e17be",
    "emu.environ_got": "0xacd04e0", "emu.realpath_stub": "0x8f64518",
}
FP_JOBS = [4, 5, 7, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24]
CALLS = {4: "0x2b7f374", 5: "0x2b6099c", 6: "0x2beb690", 7: "0x2be8ce0", 8: "0x2c077f4", 9: "0x2b624e0", 10: "0x2b7db94",
         11: "0x2b625f8", 12: "0x2b606e4", 13: "0x2ba911c", 14: "0x2b621cc", 15: "0x2ba9040", 16: "0x2b7d584",
         17: "0x2b9b914", 18: "0x2ba9514", 19: "0x2bc4ec0", 20: "0x2be3800", 21: "0x2be631c", 22: "0x2c5bb20",
         23: "0x2b9ba10", 24: "0x2bc510c", 25: "0x2c23e40"}
NEEDLES = {7: "com.test.h5gg", 20: "com.saurik.substrated", 21: "re.frida.Gadget"}
SVC = {"39 getppid": 106, "41 dup(decoy, unreachable)": 90, "20 getpid": 17, "202 sysctl": 16, "33 access": 2, "169 csops": 1}
DD = "605ECB78B136B1349488165F889A9374AE131CE9FF85C8D6604A18DA6FAF17D270E462AB4B9C1F1C4DDFC6052DB128C15AE716FA4807F06770BA98E3A4277312"
XXH3_DATA = 10114154827141908376


class T(object):
    def __init__(self):
        self.ok = self.bad = 0

    def check(self, name, got, want):
        if got == want:
            self.ok += 1
            print("  ok    %-34s %s" % (name, _s(got)))
        else:
            self.bad += 1
            print("  FAIL  %-34s got %s, want %s" % (name, _s(got), _s(want)))


def _s(v):
    s = json.dumps(v) if not isinstance(v, str) else v
    return s if len(s) < 70 else s[:67] + "..."


def get(d, path):
    for k in path.split("."):
        d = d.get(k) if isinstance(d, dict) else None
    return d


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--framework", required=True)
    ap.add_argument("--app")
    ap.add_argument("--quick", action="store_true", help="skip the string and SVC passes")
    ap.add_argument("--emu", action="store_true", help="also run an FP emulation (needs --app and a rootfs)")
    ap.add_argument("--rootfs", default="~/rootfs/ios")
    ap.add_argument("--keep", action="store_true", help="keep the temporary data dir")
    a = ap.parse_args()
    tmp = tempfile.mkdtemp(prefix="warden-selftest-")
    t = T()
    try:
        cmd = [sys.executable, os.path.join(HERE, "extract.py"), "--framework", a.framework, "--tag", "1.2.0",
               "--data-dir", tmp, "--overwrite"]
        if a.app:
            cmd += ["--app", a.app]
        if a.quick:
            cmd += ["--no-strings", "--no-svc"]
        print("$ " + " ".join(cmd))
        subprocess.check_call(cmd, stderr=subprocess.DEVNULL)
        b = json.load(open(os.path.join(tmp, "build", "1.2.0.json")))
        print("anchors / constants")
        for k, v in EXPECT.items():
            t.check(k, get(b, k), v)
        print("jobs")
        jobs = {j["idx"]: j for j in b["jobs"]}
        for i, c in CALLS.items():
            t.check("job %d call" % i, jobs[i]["call"], c)
        t.check("FP submits", b["mains"]["fp"]["submits"], FP_JOBS)
        for i, n in NEEDLES.items():
            t.check("job %d needle" % i, jobs[i].get("needle"), n)
        fpcases = {c["tag"]: c for c in b["mains"]["fp"]["recv"]["cases"]}
        t.check("FP brk tags", sorted(k for k, c in fpcases.items() if c["brk"]), [12, 13])
        t.check("FP tag 2 slot", fpcases[2]["slot"]["sp_off"], "0xc20")
        t.check("FP tag 21 slot", fpcases[21]["slot"]["sp_off"], "0xd38")
        if not a.quick:
            print("svc / strings")
            t.check("svc count", b["svc"]["count"], 232)
            t.check("svc unresolved", b["svc"]["unresolved"], [])
            t.check("svc by number", b["svc"]["by_number"], SVC)
            ref = os.path.join(ROOT, "data", "svc_numbers.json")
            if os.path.exists(ref):
                r = {x["addr"]: x["final"] for x in json.load(open(ref))}
                m = {x["addr"]: x["final"] for x in json.load(open(os.path.join(tmp, "maps", "1.2.0-svc.json")))}
                t.check("svc == data/svc_numbers.json", sum(1 for k in r if m.get(k) == r[k]), len(r))
            t.check("string helpers", b["strings"]["helpers"], 307)
            t.check("string sites", b["strings"]["sites"], 4919)
            t.check("warden version string", b.get("warden_version"), "0.2.1")
            t.check("cstring section names decoded", "__objc_methtype" in b["strings"]["real"], True)
        t.check("crash traps", b["anti_tamper"]["traps"], 90)
        t.check("inline-hook check sites", b["anti_tamper"]["hook_checks"], 91)
        print("crypto vectors")
        P = wcrypto.Params.from_build(b)
        t.check("V1('0.2.1')", P.v1enc("0.2.1"), ")(# &#,-%-")
        t.check("obf(1797955089)", P.obf(1797955089), 1848389615798750451)
        t.check("obf(21)", P.obf(21), 12961039288521493855)
        t.check("fnv('{}')", P.fnv("{}"), 12390389603827155622)
        rt = P.unwrap(P.wrap('{"A":1}', prefix=0x16))
        t.check("wrap/unwrap with CR prefix", (rt["fnv_ok"], rt["prefix"], rt["inner"]), (True, 0x16, {"A": 1}))
        if a.app:
            print("bundle hashes")
            import dd_hash
            import xxh3_files
            h, n = dd_hash.dd_hash(dd_hash.bundle_images(a.app))
            imgs = [os.path.basename(p) for p in dd_hash.bundle_images(a.app)]
            if set(imgs) <= {"Standoff2", "UnityFramework"}:
                t.check("D.D.A (Standoff2 + UnityFramework)", h, DD)
            else:
                print("  info  D.D.A over %d images = %s (the 2-image reference is %s...)" % (len(imgs), h[:16], DD[:16]))
            d3 = os.path.join(a.app, "Data", "data.unity3d")
            if os.path.exists(d3):
                t.check("C.D xxh3(data.unity3d)", xxh3_files.xxh3_file(d3), XXH3_DATA)
        if a.emu:
            if not a.app:
                ap.error("--emu needs --app")
            print("emulation (FP)")
            out = os.path.join(tmp, "emu")
            cmd = [sys.executable, os.path.join(HERE, "..", "emu", "warden_emu.py"), "fp", "--framework", a.framework,
                   "--app", a.app, "--rootfs", a.rootfs, "--build", os.path.join(tmp, "build", "1.2.0.json"), "--out", out]
            print("$ " + " ".join(cmd))
            subprocess.check_call(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            rep = json.load(open(os.path.join(out, "fp_report.json")))
            r = rep.get("report", {})
            t.check("emu fnv_ok", rep.get("fnv_ok"), True)
            t.check("emu A.B", get(r, "A.B"), "0.2.1")
            t.check("emu C.C", get(r, "C.C"), 21)
            t.check("emu C.D[0].B", (get(r, "C") or {}).get("D", [{}])[0].get("B"), XXH3_DATA)
            t.check("emu D.E.B", get(r, "D.E.B"), {"A": 1428, "B": 1428})
            imgs = get(r, "D.D.B.A")
            t.check("emu D.D.A (2 bundle images)", get(r, "D.D.A"), DD if imgs and set(os.listdir(a.app)) >= {"Standoff2"} else None)
            t.check("emu job count", len(json.load(open(os.path.join(out, "fp_jobs.json")))) - 1, 19)
    finally:
        if a.keep:
            print("kept %s" % tmp)
        else:
            shutil.rmtree(tmp, ignore_errors=True)
    print("\n%d passed, %d failed" % (t.ok, t.bad))
    sys.exit(1 if t.bad else 0)


if __name__ == "__main__":
    main()
