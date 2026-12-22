#!/usr/bin/env python3
"""Build a Warden challenge-response `arg` (server side) or decode a CR response.

    python3 tools/cr/make_challenge.py --build data/build/1.2.0.json mk \\
        '{"A":["ImGuiDrawView"],"B":["MSHookFunction"],"C":["DYLD_INSERT_LIBRARIES"],"D":["libsubstrate"],"E":["Data/data.unity3d"]}'
    python3 tools/cr/make_challenge.py --build data/build/1.2.0.json mk --lists A=UIView,ImGuiDrawView E=Info.plist
    python3 tools/cr/make_challenge.py --build data/build/1.2.0.json dec <base64 response | file>
    python3 tools/cr/make_challenge.py --build data/build/1.2.0.json open <base64 challenge | file>

arg = Base64(AES-256-CBC(PKCS7({"A": <ReportRequest JSON>, "B": FNV-1a-64(A)})))
ReportRequest = {"A": [ObjC classes], "B": [symbols], "C": [env names], "D": [image names], "E": [bundle files]};
all five keys are required (missing ones are filled with []). A malformed challenge crashes
the game (`unwrap()` -> brk), so `mk` validates before encrypting.
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "common"))
sys.path.insert(0, os.path.join(HERE, "..", "report"))
import wcrypto  # noqa: E402

KEYS = "ABCDE"


def build_request(text=None, lists=None):
    req = json.loads(text) if text else {}
    for item in lists or []:
        k, _, v = item.partition("=")
        req[k.upper()] = [x for x in v.split(",") if x]
    for k in KEYS:
        req.setdefault(k, [])
        if not isinstance(req[k], list) or not all(isinstance(x, str) for x in req[k]):
            raise SystemExit("ReportRequest.%s must be a list of strings" % k)
    return {k: req[k] for k in KEYS}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--build")
    ap.add_argument("--framework")
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("mk", help="ReportRequest -> challenge arg")
    m.add_argument("request", nargs="?", help="ReportRequest JSON")
    m.add_argument("--lists", nargs="*", help="K=a,b,c (K in A..E)")
    m.add_argument("--plaintext", action="store_true", help="print the outer plaintext too")
    d = sub.add_parser("dec", help="decode a CR response")
    d.add_argument("response")
    d.add_argument("--annotate", action="store_true")
    o = sub.add_parser("open", help="decrypt a challenge arg")
    o.add_argument("arg")
    a = ap.parse_args()
    P = wcrypto.params_from_args(a)

    def rd(x):
        return open(x).read().strip() if os.path.exists(x) else x.strip()
    if a.cmd == "mk":
        req = build_request(a.request, a.lists)
        inner = json.dumps(req, separators=(",", ":"))
        if a.plaintext:
            print(json.dumps({"A": inner, "B": P.fnv(inner)}, separators=(",", ":")), file=sys.stderr)
        print(P.challenge(inner))
    elif a.cmd == "dec":
        import decode
        print(json.dumps(decode.decode(P, rd(a.response), a.annotate), indent=1, ensure_ascii=False))
    else:
        u = P.unwrap(rd(a.arg))
        print(json.dumps(dict(fnv_ok=u["fnv_ok"], request=u["inner"]), indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
