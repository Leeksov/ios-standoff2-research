#!/usr/bin/env python3
"""Reproduce the file hashes of the `file_xxh3` job: FP C.D (Data/data.unity3d) and CR H
(bundle-relative paths from challenge list E).

    python3 tools/hash/xxh3_files.py --app path/to/Standoff2.app                       # FP C.D
    python3 tools/hash/xxh3_files.py --app path/to/Standoff2.app Info.plist Standoff2  # CR H
    python3 tools/hash/xxh3_files.py some/file --obf --build data/build/1.2.0.json

Each path is joined to the bundle directory (absolute paths are used as is), the whole file is
hashed with XXH3-64 (seed 0); an unreadable file gives -1 (u64 max). --obf also prints the
value as it appears in the report before decoding.
"""
import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "common"))


def xxh3_file(path):
    import xxhash
    h = xxhash.xxh3_64(seed=0)
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except (IOError, OSError):
        return 0xFFFFFFFFFFFFFFFF
    return h.intdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*")
    ap.add_argument("--app", help=".app directory (paths are joined to it)")
    ap.add_argument("--obf", action="store_true", help="also print the obfuscated u64")
    ap.add_argument("--build")
    ap.add_argument("--framework")
    a = ap.parse_args()
    paths = a.paths or (["Data/data.unity3d"] if a.app else [])
    if not paths:
        ap.error("no paths")
    P = None
    if a.obf:
        import wcrypto
        P = wcrypto.params_from_args(a) if (a.build or a.framework) else wcrypto.Params()
    for p in paths:
        full = p if os.path.isabs(p) or not a.app else os.path.join(a.app, p)
        v = xxh3_file(full)
        line = "%-40s %20d" % (p, v)
        if P:
            line += "  obf=%d" % P.obf(v)
        print(line)


if __name__ == "__main__":
    main()
