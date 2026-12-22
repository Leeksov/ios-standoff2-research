#!/usr/bin/env python3
"""Pull the Warden-relevant files out of a Standoff 2 .ipa.

    python3 tools/diff/fetch.py Standoff2.ipa -o /tmp/so2-1.2.1 [--data] [--frameworks]

Always extracted: Payload/<App>.app/Info.plist, the main executable and
Frameworks/UnityFramework.framework/UnityFramework. --data adds Data/data.unity3d (C.D
hash input), --frameworks adds every Mach-O under Frameworks/ (D.D hash input).
Prints the version, the suggested tag and SHA-256 of what was extracted. Nothing is written
next to the .ipa; keep the output directory outside the repository.
"""
import argparse
import hashlib
import json
import os
import plistlib
import posixpath
import shutil
import sys
import zipfile

UF = "Frameworks/UnityFramework.framework/UnityFramework"


def _safe(name):
    n = posixpath.normpath(name)
    if n.startswith("/") or n.startswith("..") or "/../" in n:
        raise ValueError("unsafe zip member: %r" % name)
    return n


def _app_root(names):
    for n in names:
        p = n.split("/")
        if len(p) >= 3 and p[0] == "Payload" and p[1].endswith(".app") and p[2] == "Info.plist":
            return "/".join(p[:2]) + "/"
    raise RuntimeError("no Payload/*.app/Info.plist in the ipa")


def _sha(path):
    hh = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            hh.update(c)
    return hh.hexdigest()


def _copy(z, name, out):
    dst = os.path.join(out, _safe(name))
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    with z.open(name) as src, open(dst, "wb") as f:
        shutil.copyfileobj(src, f, 1 << 20)
    return dst


def fetch(ipa, out, data=False, frameworks=False):
    z = zipfile.ZipFile(ipa)
    names = z.namelist()
    root = _app_root(names)
    plist = plistlib.loads(z.read(root + "Info.plist"))
    exe = plist.get("CFBundleExecutable")
    want = [root + "Info.plist", root + exe, root + UF]
    if data:
        want.append(root + "Data/data.unity3d")
    if frameworks:
        for n in names:
            if n.startswith(root + "Frameworks/") and not n.endswith("/"):
                rel = n[len(root):]
                parts = rel.split("/")
                # framework executables (Frameworks/X.framework/X) and loose dylibs
                if (len(parts) == 3 and parts[1].endswith(".framework") and parts[2] == parts[1][:-10]) or \
                        (len(parts) == 2 and parts[1].endswith(".dylib")):
                    want.append(n)
    files = {}
    for n in dict.fromkeys(want):
        if n in names:
            files[n[len(root):]] = _copy(z, n, out)
        else:
            print("missing in ipa: %s" % n, file=sys.stderr)
    app = os.path.join(out, _safe(root.rstrip("/")))
    ver = plist.get("CFBundleShortVersionString")
    return dict(ipa=os.path.abspath(ipa), app=app, framework=files.get(UF), executable=files.get(exe),
                bundle_id=plist.get("CFBundleIdentifier"), version=ver, build=plist.get("CFBundleVersion"),
                min_os=plist.get("MinimumOSVersion"), tag=ver,
                sha256={k: _sha(v) for k, v in files.items()})


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("ipa")
    ap.add_argument("-o", "--out", required=True, help="output directory (outside the repo)")
    ap.add_argument("--data", action="store_true", help="also extract Data/data.unity3d")
    ap.add_argument("--frameworks", action="store_true", help="also extract every Mach-O under Frameworks/")
    a = ap.parse_args()
    r = fetch(a.ipa, a.out, a.data, a.frameworks)
    print(json.dumps(r, indent=1))


if __name__ == "__main__":
    main()
