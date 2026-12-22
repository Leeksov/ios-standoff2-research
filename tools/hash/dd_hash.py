#!/usr/bin/env python3
"""Reproduce the FP code hash D.D.A / CR E.A (job `code_sha512`) offline.

For every image dyld reports whose path starts with the .app bundle directory (the main
executable, every framework / dylib it loads from Frameworks/, and anything injected into the
bundle), every section of segment __TEXT whose 16-byte name starts with one of
    __text il2cpp __cstring __ustring __objc_stubs __objc_methname __objc_classname
    __objc_methtype __stubs __stub_helper
is hashed with SHA-512; the 64-byte digests are sorted bytewise, concatenated and hashed
again (upper-case hex).

    python3 tools/hash/dd_hash.py --app path/to/Standoff2.app          # all bundle images
    python3 tools/hash/dd_hash.py --images Standoff2 UnityFramework     # explicit list
    python3 tools/hash/dd_hash.py --app .. --only-loaded Standoff2,UnityFramework -v

The device computes it over the images that are *loaded*; frameworks linked by the main
executable or UnityFramework are loaded at start-up, so --app (every Mach-O of the bundle
except app extensions) is the usual case. FairPlay-encrypted images (cryptid 1) give a
different value than on a device.
"""
import argparse
import hashlib
import os
import plistlib
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "common"))
from macho import MachO, is_macho  # noqa: E402

NAMES = (b"__text", b"il2cpp", b"__cstring", b"__ustring", b"__objc_stubs", b"__objc_methname",
         b"__objc_classname", b"__objc_methtype", b"__stubs", b"__stub_helper")


def bundle_images(app):
    """Main executable + Frameworks/*.framework/<exe> + Frameworks/*.dylib (no PlugIns)."""
    out = []
    pl = plistlib.load(open(os.path.join(app, "Info.plist"), "rb"))
    exe = os.path.join(app, pl.get("CFBundleExecutable", ""))
    if os.path.exists(exe):
        out.append(exe)
    fw = os.path.join(app, "Frameworks")
    if os.path.isdir(fw):
        for n in sorted(os.listdir(fw)):
            p = os.path.join(fw, n)
            if n.endswith(".framework"):
                ip = os.path.join(p, "Info.plist")
                name = n[:-10]
                if os.path.exists(ip):
                    try:
                        name = plistlib.load(open(ip, "rb")).get("CFBundleExecutable", name)
                    except Exception:  # noqa: BLE001
                        pass
                e = os.path.join(p, name)
                if is_macho(e):
                    out.append(e)
            elif n.endswith(".dylib") and is_macho(p):
                out.append(p)
    return out


def section_digests(path, verbose=False):
    mo = MachO(path)
    out = []
    for seg in mo.segments:
        if seg.name != "__TEXT":
            continue
        for s in seg.sections:
            nm = s.sectname.encode()
            if any(nm[:len(n)] == n for n in NAMES):
                data = mo.raw[mo.base + s.offset:mo.base + s.offset + s.size] if s.offset else b""
                h = hashlib.sha512(data).digest()
                out.append(h)
                if verbose:
                    print("%-28s %-18s size=%#-10x %s" % (os.path.basename(path), s.sectname, s.size, h.hex()[:16]), file=sys.stderr)
    if mo.cryptid:
        print("warning: %s is encrypted (cryptid %d)" % (path, mo.cryptid), file=sys.stderr)
    return out


def dd_hash(paths, verbose=False):
    hs = []
    for p in paths:
        hs += section_digests(p, verbose)
    return hashlib.sha512(b"".join(sorted(hs))).hexdigest().upper(), len(hs)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--app", help=".app directory")
    ap.add_argument("--images", nargs="*", help="explicit Mach-O list")
    ap.add_argument("--only-loaded", help="comma-separated basenames to keep from --app")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    paths = list(a.images or [])
    if a.app:
        paths += bundle_images(a.app)
    if a.only_loaded:
        keep = set(a.only_loaded.split(","))
        paths = [p for p in paths if os.path.basename(p) in keep]
    if not paths:
        ap.error("no images")
    h, n = dd_hash(paths, a.verbose)
    print("images=%d digests=%d" % (len(paths), n), file=sys.stderr)
    print(h)


if __name__ == "__main__":
    main()
