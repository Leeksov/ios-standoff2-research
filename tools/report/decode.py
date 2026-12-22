#!/usr/bin/env python3
"""Decode a Warden FP report or CR response (base64) into JSON.

    python3 tools/report/decode.py --build data/build/1.2.0.json fp_out.txt
    python3 tools/report/decode.py --framework UnityFramework --annotate cr_out.txt
    python3 tools/report/decode.py --build data/build/1.2.0.json --diff a.txt b.txt

Strips the CR leading random byte, AES-256-CBC decrypts, checks the outer FNV-1a, decodes
V1 strings and obfuscated u64s. --annotate adds field names from tools/report/schema_{fp,cr}.json
(the kind is guessed from the inner keys: CR has A..H at top level, FP has A..D).
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "common"))
import wcrypto  # noqa: E402


def read_input(x):
    if x == "-":
        return sys.stdin.read().strip()
    if os.path.exists(x):
        return open(x).read().strip()
    return x.strip()


def kind_of(inner):
    return "cr" if set(inner) - set("ABCD") else "fp"


def annotate(v, schema, path=""):
    if isinstance(v, dict):
        out = {}
        for k, x in v.items():
            p = path + "." + k if path else k
            meta = schema.get(p, {})
            key = "%s (%s)" % (k, meta["name"]) if "name" in meta else k
            out[key] = annotate(x, schema, p)
        return out
    if isinstance(v, list):
        return [annotate(x, schema, path) for x in v]
    return v


def flatten(v, path="", out=None):
    out = {} if out is None else out
    if isinstance(v, dict):
        for k, x in v.items():
            flatten(x, path + "." + k if path else k, out)
    elif isinstance(v, list):
        out[path + "[]#len"] = len(v)
        for i, x in enumerate(v):
            flatten(x, "%s[%d]" % (path, i), out)
    else:
        out[path] = v
    return out


def decode(P, text, ann=False, raw=False):
    u = P.unwrap(text)
    rep = P.decode_values(u["inner"])
    k = kind_of(u["inner"])
    if ann:
        rep = annotate(rep, json.load(open(os.path.join(HERE, "schema_%s.json" % k))))
    out = dict(kind=k, fnv_ok=u["fnv_ok"], fnv=u["fnv"], prefix=u["prefix"], report=rep)
    if raw:
        out["inner_raw"] = u["inner"]
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("input", nargs="+", help="base64 text, a file holding it, or - for stdin")
    ap.add_argument("--build", help="data/build/<tag>.json (key/IV and constants)")
    ap.add_argument("--framework", help="UnityFramework (constants located in the binary)")
    ap.add_argument("--annotate", action="store_true", help="add field names from the schema")
    ap.add_argument("--raw", action="store_true", help="also print the undecoded inner JSON")
    ap.add_argument("--diff", action="store_true", help="two inputs: print changed fields")
    a = ap.parse_args()
    P = wcrypto.params_from_args(a)
    if a.diff:
        if len(a.input) != 2:
            ap.error("--diff needs two inputs")
        x, y = [flatten(decode(P, read_input(i))["report"]) for i in a.input]
        for k in sorted(set(x) | set(y)):
            if x.get(k) != y.get(k):
                print("%-24s %r -> %r" % (k, x.get(k), y.get(k)))
        return
    for i in a.input:
        print(json.dumps(decode(P, read_input(i), a.annotate, a.raw), indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
