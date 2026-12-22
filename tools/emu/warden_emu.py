#!/usr/bin/env python3
"""Warden emulation bench (chomper + Unicorn, full iOS userland from a rootfs).

    python3 tools/emu/warden_emu.py fp  --framework UnityFramework --app Standoff2.app [--rootfs ~/rootfs/ios]
    python3 tools/emu/warden_emu.py cr  --framework .. --app .. --request '{"A":[],"B":[],"C":[],"D":[],"E":["Info.plist"]}' --nonce abc
    python3 tools/emu/warden_emu.py cr  --framework .. --app .. --arg <base64 challenge> --nonce abc
    python3 tools/emu/warden_emu.py crm cases.json --framework .. --app ..

Every Warden address comes from data/build/<tag>.json (found by the framework's SHA-256, or
--build): pool submit/recv, job vtables, recv counter registers, needle-scan loops, TLV,
realpath stub and the environ GOT slot. Run tools/diff/extract.py first for a new build.

Hooks: dyld image API + TASK_DYLD_INFO (all images incl. the app), TLV, thread-pool
emulation (jobs run inline, continuation style), realpath, task_threads/thread_get_state,
TASK_EXTMOD_INFO (--extmod), a fake environ (--env), accelerated __cstring needle scans,
optional import tracing (--trace-stubs/--trace-ext), syscall-number log (--svc-log) and a
generic dump of the image-blacklist Vec<String> (--dump-blacklist).
Outputs in --out: <mode>_out.txt (base64), <mode>_report.json (decoded), <mode>_jobs.json.
"""
import argparse
import atexit
import glob
import json
import logging
import os
import posixpath
import sys
import time
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(HERE, "..", "common"))
from macho import MachO, sha256_file  # noqa: E402
import wcrypto  # noqa: E402

DEFAULT_BUNDLE = "/private/var/containers/Bundle/Application/2305AA14-F491-40E0-BF02-88BDBABF51AE/Standoff2.app"
log = logging.getLogger("warden-emu")


def I(x):
    return int(x, 16) if isinstance(x, str) else x


def find_build(framework, data_dir):
    sha = sha256_file(framework)
    for p in sorted(glob.glob(os.path.join(data_dir, "build", "*.json"))):
        try:
            d = json.load(open(p))
        except ValueError:
            continue
        if d.get("framework", {}).get("sha256") == sha:
            return p
    raise SystemExit("no data/build/*.json matches %s (sha256 %s); run tools/diff/extract.py first or pass --build"
                     % (framework, sha))


class WardenEmu(object):
    def __init__(self, a):
        from chomper import Chomper
        from chomper.const import ARCH_ARM64, OS_IOS
        import chomper.os.ios.hooks as H
        from unicorn import arm64_const as R
        self.R = R
        self.a = a
        self.build = json.load(open(a.build))
        b = self.build
        self.vt_base = I(b["vtables"]["base"])
        self.jobs = {j["idx"]: j for j in b["jobs"]}
        self.roles = {j.get("role"): j["idx"] for j in b["jobs"] if j.get("role")}
        self.crypto = wcrypto.Params.from_build(b)
        self.images = []
        self.nameptr = {}
        self.queue, self.done_jobs, self.pend = [], [], []
        self.extmod = [int(x, 0) for x in a.extmod.split(",")] if a.extmod else [0] * 6
        emu_ref = self

        def _cnt(uc, addr, sz, ud):
            return len(emu_ref.images)

        def _hdr(uc, addr, sz, ud):
            i = uc.reg_read(R.UC_ARM64_REG_X0)
            return emu_ref.images[i][0] if i < len(emu_ref.images) else 0

        def _slide(uc, addr, sz, ud):
            i = uc.reg_read(R.UC_ARM64_REG_X0)
            return emu_ref.images[i][1] if i < len(emu_ref.images) else 0

        def _name(uc, addr, sz, ud):
            i = uc.reg_read(R.UC_ARM64_REG_X0)
            if i >= len(emu_ref.images):
                return 0
            if i not in emu_ref.nameptr:
                emu_ref.nameptr[i] = emu_ref.emu.create_string(emu_ref.images[i][2])
            return emu_ref.nameptr[i]
        H.hooks["__dyld_get_image_header"] = _hdr
        H.hooks["__dyld_get_image_vmaddr_slide"] = _slide
        H.hooks["__dyld_image_count"] = _cnt
        H.hooks["__dyld_get_image_name"] = _name

        self.emu = emu = Chomper(arch=ARCH_ARM64, os_type=OS_IOS, rootfs_path=os.path.expanduser(a.rootfs))
        if not a.verbose:
            for n in list(logging.root.manager.loggerDict):
                if n.startswith("chomper"):
                    logging.getLogger(n).setLevel(logging.WARNING)
            emu.logger.setLevel(logging.WARNING)
        self.uf = emu.load_module(a.framework, exec_init_array=False, exec_objc_init=False)
        self.B = self.uf.base
        self.exe_mod = None
        self.app = a.app
        exe_path = None
        if a.app:
            import plistlib
            pl = plistlib.load(open(os.path.join(a.app, "Info.plist"), "rb"))
            exe_path = os.path.join(a.app, pl.get("CFBundleExecutable", "Standoff2"))
            self.exe_name = pl.get("CFBundleExecutable", "Standoff2")
            try:
                self.exe_mod = emu.load_module(exe_path, exec_init_array=False, exec_objc_init=False)
            except Exception as e:  # noqa: BLE001
                log.warning("executable load failed: %s", e)
        self.bundle = a.bundle_path
        order = ([self.exe_mod] if self.exe_mod else []) + \
            [m for m in emu.modules if m is not self.exe_mod and m is not self.uf] + [self.uf]
        for m in order:
            mi = m.macho_info
            self.images.append((mi.image_header, m.base - mi.image_base, self.mpath(m)))
        log.info("dyld images: %d; [0]=%s last=%s", len(self.images), self.images[0][2], self.images[-1][2])
        self.map_app_files()
        self.install_hooks()

    # ---- helpers ----
    def r(self, a):
        return a - self.B if a >= self.B else a

    def A(self, x):
        return self.B + I(x)

    def mpath(self, m):
        p = getattr(m, "path", None) or m.name
        if m is self.exe_mod:
            return self.bundle + "/" + self.exe_name
        if m is self.uf:
            return self.bundle + "/Frameworks/UnityFramework.framework/UnityFramework"
        rf = os.path.expanduser(self.a.rootfs).rstrip("/")
        if p.startswith(rf):
            return p[len(rf):]
        return p

    def ret(self, uc, v):
        uc.reg_write(self.R.UC_ARM64_REG_X0, v)
        uc.reg_write(self.R.UC_ARM64_REG_PC, uc.reg_read(self.R.UC_ARM64_REG_LR))

    def map_app_files(self):
        if not self.app:
            return
        n = 0
        for dp, dn, fn in os.walk(self.app):
            for f in fn:
                full = os.path.join(dp, f)
                rel = os.path.relpath(full, self.app).replace(os.sep, "/")
                for pre in ("", "/private"):
                    b = self.bundle[len("/private"):] if self.bundle.startswith("/private") else self.bundle
                    self.emu.os.forward_path(pre + b + "/" + rel, full)
                n += 1
        log.info("mapped %d app files under %s", n, self.bundle)

    # ---- hooks ----
    def install_hooks(self):
        emu, R, b = self.emu, self.R, self.build
        em = b["emu"]
        # TLV
        tlv = em["tlv"]
        if tlv:
            thunk = emu.read_u64(self.A(tlv["thread_vars"]))
            tdata = (self.A(tlv["thread_data"]), tlv["thread_data_size"]) if tlv.get("thread_data") else None
            bss = tlv.get("thread_bss_size", 0)
            tls = {}

            def tlv_get(uc, addr, size, ud):
                desc = uc.reg_read(R.UC_ARM64_REG_X0)
                off = emu.read_u64(desc + 16)
                if 0 not in tls:
                    blk = emu.create_buffer(0x1000 + bss)
                    init = emu.read_bytes(*tdata) if tdata else b""
                    emu.write_bytes(blk, init + b"\0" * (bss + 0x200))
                    tls[0] = blk
                uc.reg_write(R.UC_ARM64_REG_X0, tls[0] + off)
                uc.reg_write(R.UC_ARM64_REG_PC, uc.reg_read(R.UC_ARM64_REG_LR))
            emu.add_hook(thunk, tlv_get)
        # thread pool (continuation style)
        self.tramp = emu.create_buffer(16)
        emu.write_u32(self.tramp, 0xD65F03C0)
        emu.add_hook(self.A(b["pool"]["submit"]), self.h_submit)
        emu.add_hook(self.tramp, self.h_done)
        self.counters = {self.A(k): getattr(R, "UC_ARM64_REG_" + v.upper()) for k, v in em["recv_counters"].items() if v}
        self.empty = b["pool"]["empty_tag"]
        emu.add_hook(self.A(b["pool"]["recv"]), self.h_recv)
        # realpath
        if em.get("realpath_stub"):
            emu.add_hook(self.A(em["realpath_stub"]), self.h_realpath)
        # TASK_DYLD_INFO / TASK_EXTMOD_INFO
        self.patch_task_info()
        # needle scans
        if not self.a.no_scan_accel:
            for sc in em.get("scans", []):
                if sc.get("not_found") and sc.get("len_slot"):
                    emu.add_hook(self.A(sc["entry"]), self.mk_scan(sc))
        # mach thread APIs
        for name, h in (("_task_threads", self.h_task_threads), ("_thread_get_state", self.h_tgs), ("_vm_deallocate", self.h_vmd)):
            try:
                emu.add_hook(name, h)
            except Exception as e:  # noqa: BLE001
                log.warning("hook %s failed: %s", name, e)
        # environ
        if self.a.env and em.get("environ_got") and "environ_fnv" in self.roles:
            emu.add_hook(self.A(self.jobs[self.roles["environ_fnv"]]["call"]), self.h_fixenv)
        if self.a.svc_log:
            self.svc_seen = {}
            svcmap = os.path.join(os.path.dirname(os.path.dirname(self.a.build)), b["svc"]["map"]) if b.get("svc") else None
            if svcmap and os.path.exists(svcmap):
                for row in json.load(open(svcmap)):
                    emu.add_hook(self.A(row["addr"]), self.h_svc)
                atexit.register(self.dump_svc)
        if self.a.trace_stubs or self.a.trace_ext:
            from unicorn import UC_HOOK_BLOCK
            self.stubcnt = Counter()
            self.mo = MachO(self.a.framework)
            self.stubs = self.mo.stubs
            st = self.mo.sect("__TEXT", "__stubs")
            self.stub_lo, self.stub_hi = st.addr, st.end
            self.uf_end = self.B + max(s.vmaddr + s.vmsize for s in self.mo.segments)
            emu.uc.hook_add(UC_HOOK_BLOCK, self.h_trace)
            atexit.register(lambda: log.info("STUBCOUNTS %s", self.stubcnt.most_common(80)))
        if self.a.dump_blacklist and "image_blacklist" in self.roles:
            self.blacklist = None
            for name in ("_strlen", "_memcmp"):
                try:
                    emu.add_hook(name, self.h_blacklist)
                except Exception as e:  # noqa: BLE001
                    log.warning("hook %s failed: %s", name, e)

    def h_submit(self, uc, addr, size, ud):
        R, emu = self.R, self.emu
        data = uc.reg_read(R.UC_ARM64_REG_X2)
        vt = uc.reg_read(R.UC_ARM64_REG_X3)
        fn = emu.read_u64(vt + 0x18)
        lr = uc.reg_read(R.UC_ARM64_REG_LR)
        idx = (self.r(vt) - self.vt_base) // 0x20
        buf = emu.create_buffer(0x200)
        emu.write_bytes(buf, b"\0" * 0x200)
        self.pend.append(dict(idx=idx, fn=fn, lr=lr, buf=buf, sp=uc.reg_read(R.UC_ARM64_REG_SP), t=time.time()))
        log.info("job#%d (%s) fn=%#x start (from %#x)", idx, self.jobs.get(idx, {}).get("role"), self.r(fn), self.r(lr))
        if self.a.mode != "fp":
            self.log_job_input(idx, data)
        uc.reg_write(R.UC_ARM64_REG_X0, data)
        uc.reg_write(R.UC_ARM64_REG_X8, buf)
        uc.reg_write(R.UC_ARM64_REG_LR, self.tramp)
        uc.reg_write(R.UC_ARM64_REG_PC, fn)

    def log_job_input(self, idx, data):
        emu = self.emu
        try:
            if data > 0x1000:
                q = [emu.read_u64(data + 8 * k) for k in range(3)]
                ptr, ln = q[0], q[2]
                desc = "data=%s" % [hex(v) for v in q]
                if 0 < ln < 64 and ptr > 0x1000:
                    ents = []
                    for k in range(ln):
                        a, c, l = [emu.read_u64(ptr + 24 * k + 8 * j) for j in range(3)]
                        if 0 < l < 512 and a > 0x1000:
                            ents.append(emu.read_bytes(a, l))
                        else:
                            ents = None
                            break
                    desc += " strs=%r" % ents if ents else " u64s=%s" % [hex(emu.read_u64(ptr + 8 * k)) for k in range(ln)]
                log.info("job#%d input %s", idx, desc)
        except Exception as ex:  # noqa: BLE001
            log.info("job input dump failed: %s", ex)

    def h_done(self, uc, addr, size, ud):
        R, emu = self.R, self.emu
        p = self.pend.pop()
        msg = emu.read_bytes(p["buf"], 0x60)
        log.info("job#%d done tag=%d %.1fs", p["idx"], msg[0], time.time() - p["t"])
        self.done_jobs.append(dict(idx=p["idx"], role=self.jobs.get(p["idx"], {}).get("role"), fn=hex(self.r(p["fn"])),
                                   caller=hex(self.r(p["lr"])), tag=msg[0], msg=msg.hex(), secs=round(time.time() - p["t"], 1)))
        self.queue.append(msg)
        uc.reg_write(R.UC_ARM64_REG_SP, p["sp"])
        uc.reg_write(R.UC_ARM64_REG_X0, 0)
        uc.reg_write(R.UC_ARM64_REG_PC, p["lr"])

    def h_recv(self, uc, addr, size, ud):
        R, emu = self.R, self.emu
        out = uc.reg_read(R.UC_ARM64_REG_X0)
        lr = uc.reg_read(R.UC_ARM64_REG_LR)
        creg = self.counters.get(lr, R.UC_ARM64_REG_X25)
        base = uc.reg_read(creg)
        if not self.queue:
            log.info("recv empty: pending counter %d -> 0", emu.read_u64(base + 0x30))
            emu.write_u64(base + 0x30, 0)
            emu.write_u8(out, self.empty)
            uc.reg_write(R.UC_ARM64_REG_PC, lr)
            return
        m = self.queue.pop(0)
        emu.write_bytes(out, m)
        log.info("recv tag=%d", m[0])
        c = emu.read_u64(base + 0x30)
        if 0 < c < 1000:
            emu.write_u64(base + 0x30, c - 1)
        uc.reg_write(R.UC_ARM64_REG_PC, lr)

    def h_realpath(self, uc, addr, size, ud):
        R, emu = self.R, self.emu
        p = emu.read_string(uc.reg_read(R.UC_ARM64_REG_X0))
        out = uc.reg_read(R.UC_ARM64_REG_X1)
        rr = posixpath.normpath(p) if p.startswith("/") else posixpath.normpath("/" + p)
        if rr.startswith("/var/"):
            rr = "/private" + rr
        if out:
            emu.write_bytes(out, rr.encode() + b"\0")
            res = out
        else:
            res = emu.create_string(rr)
        log.info("realpath(%r) -> %r", p, rr)
        self.ret(uc, res)

    def patch_task_info(self):
        import chomper.os.ios.mach as M
        from chomper.utils import int_to_bytes
        orig = M.MachMsgHandler._handle_task_info
        me = self
        aii = [None]

        def build_aii():
            emu = me.emu
            ents = [(h, p) for h, sl, p in me.images]
            arr = emu.create_buffer(24 * len(ents))
            for i, (base, path) in enumerate(ents):
                emu.write_u64(arr + 24 * i, base)
                emu.write_u64(arr + 24 * i + 8, emu.create_string(path))
                emu.write_u64(arr + 24 * i + 16, 0)
            a = emu.create_buffer(0x200)
            emu.write_bytes(a, b"\0" * 0x200)
            emu.write_u32(a, 17)
            emu.write_u32(a + 4, len(ents))
            emu.write_u64(a + 8, arr)
            emu.write_u64(a + 0x78, a)
            return a

        def _ti(self_, msg, msgh):
            flavor = self_.emu.read_s32(msg + 0x20)
            if flavor == 17:  # TASK_DYLD_INFO
                if aii[0] is None:
                    aii[0] = build_aii()
                hdr = M.MachMsgHeader(msgh_bits=0, msgh_size=60, msgh_remote_port=0, msgh_local_port=0, msgh_voucher_port=0, msgh_id=msgh.msgh_id + 100)
                body = M.MachMsgBody(msgh_descriptor_count=0)
                data = int_to_bytes(aii[0], 8) + int_to_bytes(0x200, 8) + int_to_bytes(1, 4)
                self_.write_msg(msg, hdr, body, int_to_bytes(0, 8), int_to_bytes(5, 4), data)
                return 0
            if flavor == 19:  # TASK_EXTMOD_INFO
                hdr = M.MachMsgHeader(msgh_bits=0, msgh_size=40 + 64, msgh_remote_port=0, msgh_local_port=0, msgh_voucher_port=0, msgh_id=msgh.msgh_id + 100)
                body = M.MachMsgBody(msgh_descriptor_count=0)
                data = b"U" * 16 + b"".join(int_to_bytes(v, 8) for v in me.extmod)
                log.info("task_info(TASK_EXTMOD_INFO) -> %s", me.extmod)
                self_.write_msg(msg, hdr, body, int_to_bytes(0, 8), int_to_bytes(16, 4), data)
                return 0
            return orig(self_, msg, msgh)
        M.MachMsgHandler._handle_task_info = _ti

    def mk_scan(self, sc):
        R, emu = self.R, self.emu
        needle = sc["needle"].encode("latin1")
        breg = getattr(R, "UC_ARM64_REG_" + sc["buf_reg"].upper())
        slot = I(sc["len_slot"])
        nf, fd, x9off = self.A(sc["not_found"]), self.A(sc["found"]), sc["x9_off"]

        def h(uc, addr, size, ud):
            buf = uc.reg_read(breg)
            n = emu.read_u64(uc.reg_read(R.UC_ARM64_REG_SP) + slot)
            data = emu.read_bytes(buf, n) if n else b""
            i = data.find(needle)
            if i >= 0 and i > n - len(needle) - 1:  # last position is never compared (off by one)
                i = -1
            if i < 0:
                uc.reg_write(R.UC_ARM64_REG_PC, nf)
            else:
                log.info("scan %r HIT buf=%#x len=%d off=%d", needle, buf, n, i)
                uc.reg_write(R.UC_ARM64_REG_X9, buf + x9off + i)
                uc.reg_write(R.UC_ARM64_REG_X8, n - len(needle) - i)
                uc.reg_write(R.UC_ARM64_REG_PC, fd)
        return h

    def h_task_threads(self, uc, a, s, u):
        R, emu = self.R, self.emu
        lp = uc.reg_read(R.UC_ARM64_REG_X1)
        cp = uc.reg_read(R.UC_ARM64_REG_X2)
        arr = emu.create_buffer(16)
        emu.write_u32(arr, 0x1103)
        emu.write_u64(lp, arr)
        emu.write_u32(cp, 1)
        self.ret(uc, 0)

    def h_tgs(self, uc, a, s, u):
        R, emu = self.R, self.emu
        st = uc.reg_read(R.UC_ARM64_REG_X2)
        cp = uc.reg_read(R.UC_ARM64_REG_X3)
        c = emu.read_u32(cp)
        emu.write_bytes(st, b"\0" * (4 * c))
        self.ret(uc, 0)

    def h_vmd(self, uc, a, s, u):
        self.ret(uc, 0)

    def h_fixenv(self, uc, a, s, u):
        emu = self.emu
        pv = emu.read_u64(self.A(self.build["emu"]["environ_got"]))
        envs = self.a.env
        arr = emu.create_buffer(8 * (len(envs) + 1))
        for i, e in enumerate(envs):
            emu.write_u64(arr + 8 * i, emu.create_string(e))
        emu.write_u64(arr + 8 * len(envs), 0)
        emu.write_u64(pv, arr)
        log.info("environ -> %d entries", len(envs))

    def h_svc(self, uc, a, s, u):
        n = uc.reg_read(self.R.UC_ARM64_REG_X16) & 0xFFFFFFFF
        self.svc_seen[hex(self.r(a))] = n

    def dump_svc(self):
        p = os.path.join(self.a.out, "svc_dyn.txt")
        with open(p, "w") as f:
            for k, v in sorted(self.svc_seen.items()):
                f.write("%s %d\n" % (k, v))
        log.info("svc log: %d sites -> %s", len(self.svc_seen), p)

    def h_trace(self, uc, a, s, u):
        R, emu = self.R, self.emu
        if not self.pend:
            return
        idx = self.pend[-1]["idx"]
        r = a - self.B
        if self.a.trace_stubs and self.stub_lo <= r < self.stub_hi:
            n = self.stubs.get(r, hex(r))
            self.stubcnt[(idx, n)] += 1
            if self.stubcnt[(idx, n)] <= 3 and n not in ("_malloc", "_free", "_memcpy", "_calloc", "_realloc", "_bcmp", "_memcmp", "_memmove", "_memset", "_bzero"):
                log.info("STUB job#%d %s x0=%#x x1=%#x %s", idx, n, uc.reg_read(R.UC_ARM64_REG_X0), uc.reg_read(R.UC_ARM64_REG_X1), self.peek(uc))
        if self.a.trace_ext and not (self.B <= a < self.uf_end):
            lr = uc.reg_read(R.UC_ARM64_REG_LR)
            if self.B <= lr < self.uf_end:
                k = (idx, a, lr)
                self.stubcnt[k] += 1
                if self.stubcnt[k] == 1:
                    try:
                        nm = emu.debug_symbol(a)
                    except Exception:  # noqa: BLE001
                        nm = hex(a)
                    log.info("EXT job#%d -> %s from %#x %s", idx, nm, self.r(lr), self.peek(uc))

    def peek(self, uc):
        out = []
        for reg in (self.R.UC_ARM64_REG_X0, self.R.UC_ARM64_REG_X1):
            try:
                bb = self.emu.read_bytes(uc.reg_read(reg), 48)
                if 32 <= bb[0] < 127:
                    out.append(repr(bb.split(b"\0")[0]))
            except Exception:  # noqa: BLE001
                pass
        return " ".join(out)

    def h_blacklist(self, uc, a, s, u):
        """Generic: while the image-blacklist job runs, look for an array of >= 8 Rust Strings
        ({ptr, cap, len}, printable) referenced from its registers or stack frame."""
        if self.blacklist is not None or not self.pend or self.pend[-1]["idx"] != self.roles["image_blacklist"]:
            return
        self.bl_calls = getattr(self, "bl_calls", 0) + 1
        if self.bl_calls > 64:
            return
        R, emu = self.R, self.emu
        vals = [uc.reg_read(getattr(R, "UC_ARM64_REG_X%d" % i)) for i in range(19, 29)]
        sp = uc.reg_read(R.UC_ARM64_REG_SP)
        fp = uc.reg_read(R.UC_ARM64_REG_X29)
        for base, n in ((sp, 0x1000), (fp - 0x800, 0x800)):
            try:
                blob = emu.read_bytes(base, n)
            except Exception:  # noqa: BLE001
                continue
            vals += [int.from_bytes(blob[i:i + 8], "little") for i in range(0, n, 8)]

        def strings_at(p):
            out = []
            for k in range(256):
                try:
                    sp_, cap, ln = [emu.read_u64(p + 24 * k + 8 * j) for j in range(3)]
                except Exception:  # noqa: BLE001
                    break
                if not (0 < ln <= cap < 4096 and sp_ > 0x100000):
                    break
                try:
                    bb = emu.read_bytes(sp_, ln)
                except Exception:  # noqa: BLE001
                    break
                if not all(32 <= c < 127 for c in bb):
                    break
                out.append(bb.decode())
            return out
        best = []
        for v in dict.fromkeys(vals):
            if v < 0x100000 or v & 7:
                continue
            got = strings_at(v)
            if len(got) > len(best):
                best = got
        if len(best) >= 8:
            self.blacklist = best
            path = os.path.join(self.a.out, "job24_blacklist.json")
            json.dump(best, open(path, "w"), indent=0)
            log.info("blacklist Vec<String> (%d entries) -> %s", len(best), path)

    # ---- runs ----
    def call(self, which, *args):
        emu = self.emu
        ent = self.build["exports"][which]
        return emu.call_address(self.A(ent["stub"]), *args)

    def decode(self, s):
        try:
            u = self.crypto.unwrap(s)
            return dict(fnv_ok=u["fnv_ok"], prefix=u["prefix"], report=self.crypto.decode_values(u["inner"]))
        except Exception as e:  # noqa: BLE001
            return dict(error=str(e))

    def run_fp(self):
        r = self.call("fp")
        return self.emu.read_string(r)

    def run_cr(self, arg, nonce):
        emu = self.emu
        r = self.call("cr", emu.create_string(arg), emu.create_string(nonce))
        return emu.read_string(r)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["fp", "cr", "crm"])
    ap.add_argument("cases", nargs="?", help="crm: JSON list of [request-or-arg, nonce]")
    ap.add_argument("--framework", required=True)
    ap.add_argument("--app", help="Standoff2.app directory (Info.plist, executable, Data/)")
    ap.add_argument("--rootfs", default="~/rootfs/ios")
    ap.add_argument("--build", help="data/build/<tag>.json (default: matched by framework SHA-256)")
    ap.add_argument("--data-dir", default=os.path.join(ROOT, "data"))
    ap.add_argument("--out", default=".", help="output directory")
    ap.add_argument("--bundle-path", default=DEFAULT_BUNDLE, help="device path the app pretends to live at")
    ap.add_argument("--arg", help="cr: base64 challenge as the server sends it")
    ap.add_argument("--request", help="cr: ReportRequest JSON; the challenge is built from it")
    ap.add_argument("--nonce", default="", help="cr: nonce string")
    ap.add_argument("--env", action="append", help="environ entry NAME=VALUE (repeat); replaces the environ seen by the environ job")
    ap.add_argument("--extmod", help="TASK_EXTMOD_INFO counters, 6 comma-separated ints")
    ap.add_argument("--no-scan-accel", action="store_true", help="run the __cstring needle loops instruction by instruction")
    ap.add_argument("--trace-stubs", action="store_true")
    ap.add_argument("--trace-ext", action="store_true")
    ap.add_argument("--svc-log", action="store_true", help="write svc_dyn.txt (addr, x16) for tools/svc/svc_scan.py --dyn")
    ap.add_argument("--dump-blacklist", action="store_true", help="write job24_blacklist.json")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(name)s %(message)s")
    log.setLevel(logging.INFO)
    if not a.verbose:
        for hd in logging.root.handlers:
            hd.addFilter(lambda r: not r.name.startswith("chomper") or r.levelno >= logging.WARNING)
    if not a.build:
        a.build = find_build(a.framework, a.data_dir)
    log.info("build json: %s", a.build)
    os.makedirs(a.out, exist_ok=True)
    W = WardenEmu(a)
    t = time.time()
    try:
        if a.mode == "fp":
            s = W.run_fp()
            open(os.path.join(a.out, "fp_out.txt"), "w").write(s)
            dec = W.decode(s)
            json.dump(dec, open(os.path.join(a.out, "fp_report.json"), "w"), indent=1, ensure_ascii=False)
            print("OUT", len(s), s[:120])
            print(json.dumps(dec, ensure_ascii=False)[:1500])
        elif a.mode == "cr":
            arg = a.arg or (W.crypto.challenge(a.request) if a.request else None)
            if not arg:
                ap.error("cr needs --arg or --request")
            s = W.run_cr(arg, a.nonce)
            open(os.path.join(a.out, "cr_out.txt"), "w").write(s)
            dec = W.decode(s)
            json.dump(dec, open(os.path.join(a.out, "cr_report.json"), "w"), indent=1, ensure_ascii=False)
            print("OUT", len(s), s[:120])
            print(json.dumps(dec, ensure_ascii=False)[:1500])
        else:
            cases = json.load(open(a.cases))
            results = []
            for i, (req, nonce) in enumerate(cases):
                W.queue.clear()
                W.pend.clear()
                del W.done_jobs[:]
                if isinstance(req, dict):
                    req = json.dumps(req, separators=(",", ":"))
                if req.startswith("RAW:"):
                    arg = req[4:]
                elif req.startswith("PT:"):  # outer plaintext given verbatim
                    arg = W.crypto.encrypt(req[3:])
                else:
                    arg = W.crypto.challenge(req)
                log.info("=== case %d request=%r nonce=%r", i, req[:200], nonce)
                try:
                    s = W.run_cr(arg, nonce)
                    results.append(dict(request=req, nonce=nonce, out=s, decoded=W.decode(s), jobs=list(W.done_jobs)))
                except Exception as ex:  # noqa: BLE001
                    log.info("case %d exception %s", i, str(ex)[-200:])
                    results.append(dict(request=req, nonce=nonce, exc=str(ex)[-300:], jobs=list(W.done_jobs)))
                json.dump(results, open(os.path.join(a.out, "crm_results.json"), "w"), indent=1, ensure_ascii=False)
            print("cases: %d -> %s" % (len(results), os.path.join(a.out, "crm_results.json")))
    finally:
        json.dump(W.done_jobs + [dict(pending=[dict(idx=p["idx"], fn=hex(W.r(p["fn"]))) for p in W.pend])],
                  open(os.path.join(a.out, "%s_jobs.json" % a.mode), "w"), indent=1)
        log.info("done %.1fs", time.time() - t)


if __name__ == "__main__":
    main()
