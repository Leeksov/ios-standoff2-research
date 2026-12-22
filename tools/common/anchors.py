"""Build-independent locators for the Warden module (no IDA, no hardcoded addresses).

Every function takes a MachO (common.macho) and returns plain data. extract.py chains them.
"""
import bisect
import collections
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import arm  # noqa: E402
import warden  # noqa: E402


class Module(object):
    """Warden code range with cached words, disassembly and function starts."""

    def __init__(self, mo):
        self.mo = mo
        self.entries = warden.entries(mo)
        self.lo, self.hi = warden.warden_range(mo)
        self.code = mo.read(self.lo, self.hi - self.lo)
        self.W = struct.unpack_from("<%dI" % (len(self.code) // 4), self.code)
        self.D = arm.Disasm(mo)
        self._insns = None
        self._starts = None
        self.extra_starts = set()

    def w(self, a):
        if self.lo <= a < self.hi:
            return self.W[(a - self.lo) // 4]
        return self.mo.u32(a)

    def inside(self, a):
        return a is not None and self.lo <= a < self.hi

    @property
    def insns(self):
        if self._insns is None:
            self._insns = self.D.range(self.lo, self.hi)
        return self._insns

    def bl_sites(self):
        """[(site, target)] for every BL in the module."""
        out = []
        for i, w in enumerate(self.W):
            t = arm.bl_target(w, self.lo + 4 * i)
            if t is not None:
                out.append((self.lo + 4 * i, t))
        return out

    # ---- functions ----
    def starts(self):
        if self._starts is None:
            s = set(self.extra_starts)
            for e in self.entries.values():
                if self.inside(e["target"]):
                    s.add(e["target"])
            for site, t in self.bl_sites():
                if self.inside(t):
                    s.add(t)
            n = len(self.W)
            for i in range(1, n - 1):
                w = self.W[i]
                p = self.W[i - 1]
                if not (arm.is_ret(p) or arm.is_brk(p) or (p & 0xFC000000) == 0x14000000 or p == 0 or (p & 0xFFFF0000) == 0):
                    continue
                if (w & 0xFFC003E0) == 0xA98003E0:  # stp ..,[sp,#-N]!
                    s.add(self.lo + 4 * i)
                elif (w & 0xFF8003FF) == 0xD10003FF and (self.W[i + 1] & 0xFFC003E0) in (0xA90003E0, 0xA98003E0):
                    s.add(self.lo + 4 * i)
            self._starts = sorted(s)
        return self._starts

    def add_starts(self, addrs):
        self.extra_starts.update(a for a in addrs if self.inside(a))
        self._starts = None

    def func_of(self, a):
        st = self.starts()
        i = bisect.bisect_right(st, a) - 1
        return st[i] if i >= 0 else None

    def func_end(self, f):
        st = self.starts()
        i = bisect.bisect_right(st, f)
        return st[i] if i < len(st) else self.hi

    def func_bytes(self, f):
        return self.mo.read(f, self.func_end(f) - f)

    def func_info(self, f):
        e = self.func_end(f)
        b = self.mo.read(f, e - f)
        n = len(b) // 4
        ws = struct.unpack_from("<%dI" % n, b)
        calls = sorted({arm.bl_target(w, f + 4 * k) for k, w in enumerate(ws) if arm.bl_target(w, f + 4 * k) is not None})
        svcs = sum(1 for w in ws if w == 0xD4000001)
        return dict(addr=hex(f), size=e - f, hash=arm.masked_hash(b), ncalls=len(calls), nsvc=svcs)


# ---------------------------------------------------------------------------
def adrp_add_targets(mod, lo, hi, reg=None):
    """[(site, rd, target)] for adrp+add pairs inside [lo,hi)."""
    out = []
    pages = {}
    for a in range(lo, hi, 4):
        w = mod.w(a)
        p = arm.adrp(w, a)
        if p:
            pages[p[0]] = (p[1], a)
            continue
        ad = arm.add_imm(w)
        if ad and ad[1] in pages and a - pages[ad[1]][1] < 64:
            if reg is None or ad[0] == reg:
                out.append((a, ad[0], pages[ad[1]][0] + ad[2]))
    return out


def find_pool(mod):
    """Submit: the BL target called with x3 = adrp+add of a vtable (in __DATA_CONST).
    Recv: the BL target followed by `ldrb wT,[sp,#n]; cmp wT,#empty; b.eq loop`.
    Returns dict(submit, recv, empty_tag, submit_sites=[(site, vtable)], recv_sites=[...])."""
    mo = mod.mo
    dc = mo.seg("__DATA_CONST")
    lo_dc, hi_dc = (dc.vmaddr, dc.vmaddr + dc.vmsize) if dc else (0, 0)
    cnt = collections.Counter()
    vt_sites = collections.defaultdict(list)
    for site, t in mod.bl_sites():
        # x3 in the 3 insns before
        x3 = None
        for k in (1, 2, 3, 4):
            a = site - 4 * k
            ad = arm.add_imm(mod.w(a))
            if ad and ad[0] == 3:
                p = arm.adrp(mod.w(a - 4), a - 4)
                if p and p[0] == 3:
                    x3 = p[1] + ad[2]
                break
        if x3 is not None and lo_dc <= x3 < hi_dc:
            cnt[t] += 1
            vt_sites[t].append((site, x3))
    if not cnt:
        raise RuntimeError("pool submit not found")
    submit = cnt.most_common(1)[0][0]
    recv = collections.Counter()
    rsites = collections.defaultdict(list)
    for site, t in mod.bl_sites():
        w1, w2, w3 = mod.w(site + 4), mod.w(site + 8), mod.w(site + 12)
        # ldrb wT,[sp,#imm] = 0x394003E0 | imm<<10 | T ; cmp wT,#imm = 0x7100001F | imm<<10 | T<<5
        if (w1 & 0xFFC003E0) == 0x394003E0 and (w2 & 0xFFC0001F) == 0x7100001F and ((w2 >> 5) & 31) == (w1 & 31) \
                and (w3 & 0xFF00001F) == 0x54000000:
            empty = (w2 >> 10) & 0xFFF
            recv[(t, empty)] += 1
            rsites[(t, empty)].append(site)
    if not recv:
        raise RuntimeError("pool recv not found")
    (rt, empty), _ = recv.most_common(1)[0]
    return dict(submit=submit, recv=rt, empty_tag=empty, submit_sites=vt_sites[submit], recv_sites=rsites[(rt, empty)])


def recv_loops(mod, recv_sites):
    """For each recv call site: the pending-counter register (`ldr x8,[xC,#0x30]; cbz` before the
    call), the message slot, and the tag jump table that follows
    (`sub w8,wT,#1; ...; cmp w8,#N; b.hi default; adr x9,base; ldrsw x10,[xTab,x8,lsl #2]`)."""
    out = []
    for site in recv_sites:
        r = dict(site=hex(site), ret=hex(site + 4))
        for k in range(1, 6):
            w = mod.w(site - 4 * k)
            l = arm.ldst_uimm(w)
            if l and l[3] and l[2] == 0x30 and l[4] == 8:
                r["counter_reg"] = "x%d" % l[1]
                r["counter_off"] = 0x30
                break
        w1 = mod.w(site + 4)
        r["msg_sp_off"] = hex(((w1 >> 10) & 0xFFF))
        # jump table
        for a in range(site + 16, site + 4 * 40, 4):
            w = mod.w(a)
            ad = arm.adr(w, a)
            if ad is None:
                continue
            ld = mod.w(a + 4)  # ldrsw x10,[xT, x8, lsl #2] = 0xB8A07800|...
            if (ld & 0xFFE0FC00) != 0xB8A07800:
                continue
            treg = (ld >> 5) & 31
            # bound: cmp w8,#N before
            n = None
            first = 1
            for b in range(a - 4, a - 40, -4):
                wb = mod.w(b)
                if (wb & 0xFFC0001F) == 0x7100001F:
                    n = ((wb >> 10) & 0xFFF) + 1
                    break
            for b in range(a - 4, site, -4):
                wb = mod.w(b)
                # sub w8, wT, #imm = 0x51000000
                if (wb & 0xFF800000) == 0x51000000 and (wb & 31) == 8:
                    first = (wb >> 10) & 0xFFF
                    break
            tab = find_table_base(mod, a, treg, ad[1], n)
            r.update(dispatch=hex(a), adr_base=hex(ad[1]), table_reg="x%d" % treg, ncases=n, first_tag=first)
            if tab is not None:
                r["table"] = hex(tab)
                cases = []
                for i in range(n or 0):
                    e = struct.unpack("<i", mod.mo.read(tab + 4 * i, 4))[0]
                    tgt = ad[1] + e
                    cases.append(dict(tag=i + first, target=hex(tgt), brk=arm.is_brk(mod.w(tgt)) if mod.inside(tgt) else None,
                                      slot=case_slot(mod, tgt)))
                r["cases"] = cases
            break
        out.append(r)
    return out


def find_table_base(mod, dispatch, treg, base, n):
    """Last adrp+add into treg before the dispatch (searching the containing function) whose
    entries all land inside the module."""
    f = mod.func_of(dispatch) or mod.lo
    best = None
    for site, rd, t in adrp_add_targets(mod, f, dispatch, reg=treg):
        if n:
            try:
                es = struct.unpack("<%di" % n, mod.mo.read(t, 4 * n))
            except Exception:
                continue
            if all(mod.inside(base + e) for e in es):
                best = t
    return best


def case_slot(mod, tgt):
    """Where a recv case stores its payload: the first [sp,#off] the handler touches
    (`str/strb [sp,#off]` = direct slot, `ldr x?,[sp,#off]` = pointer to a heap slot)."""
    if not mod.inside(tgt):
        return None
    for a in range(tgt, min(tgt + 4 * 12, mod.hi), 4):
        w = mod.w(a)
        if arm.is_brk(w):
            return None
        l = arm.ldst_uimm(w)
        if l and l[1] == 31:
            if l[3]:
                # load from the message buffer itself is skipped: it is the payload read
                nxt = arm.ldst_uimm(mod.w(a + 4))
                if nxt and nxt[1] == 31 and not nxt[3]:
                    return dict(kind="value", sp_off=hex(nxt[2]), size=nxt[4], src_off=hex(l[2]))
                return dict(kind="ptr", sp_off=hex(l[2]))
            return dict(kind="value", sp_off=hex(l[2]), size=l[4])
    return None


def find_vtables(mod, pool):
    """Job vtable table: contiguous 32-byte {drop, size, align, call} records in __DATA_CONST
    around the vtables passed to submit."""
    mo = mod.mo
    refs = sorted({vt for _, vt in pool["submit_sites"]})

    def ok(a):
        d = mo.ptr(a)
        sz = mo.ptr(a + 8)
        al = mo.ptr(a + 16)
        c = mo.ptr(a + 24)
        f = mo.fixups
        return (mod.inside(d) and mod.inside(c) and a in f and a + 24 in f and (a + 8) not in f and (a + 16) not in f
                and sz is not None and sz < 0x10000 and al in (1, 2, 4, 8, 16))
    lo = refs[0]
    while ok(lo - 32):
        lo -= 32
    hi = refs[-1]
    while ok(hi + 32):
        hi += 32
    if not all(ok(a) for a in range(lo, hi + 32, 32)):
        raise RuntimeError("vtable run is not contiguous")
    out = []
    for i, a in enumerate(range(lo, hi + 32, 32)):
        out.append(dict(idx=i, vtable=hex(a), drop=hex(mo.ptr(a)), size=mo.ptr(a + 8), align=mo.ptr(a + 16), call=hex(mo.ptr(a + 24))))
    return lo, out


def submits_by_main(mod, pool, vt_base, mains):
    """{main: sorted vtable indices submitted from it}"""
    out = {}
    for name, (lo, hi) in mains.items():
        out[name] = sorted({(vt - vt_base) // 32 for site, vt in pool["submit_sites"] if lo <= site < hi})
    return out


def find_needle_scans(mod, f):
    """Unrolled byte-compare loops (`ldurb/ldrb wN,[x9,#k]; cmp wN,#c; b.ne next`) inside f.
    Returns [dict(needle, entry, buf_reg, x9_off, found, not_found, len_slot)]."""
    end = mod.func_end(f)
    out = []
    a = f
    while a < end - 12:
        w = mod.w(a)
        # add x9, xB, #k ; b L
        ad = arm.add_imm(w)
        bt = arm.b_target(mod.w(a + 4), a + 4)
        if ad and ad[0] == 9 and bt is not None and bt > a:
            chars = {}
            b = bt
            while b < end - 8:
                wl = mod.w(b)
                # ldurb w10,[x9,#simm9] = 0x38400000 ; ldrb w10,[x9,#uimm] = 0x39400000
                if (wl & 0xFFE00C00) == 0x38400000 and ((wl >> 5) & 31) == 9:
                    off = arm.sx((wl >> 12) & 0x1FF, 9)
                elif (wl & 0xFFC00000) == 0x39400000 and ((wl >> 5) & 31) == 9:
                    off = (wl >> 10) & 0xFFF
                else:
                    break
                wc = mod.w(b + 4)
                if (wc & 0xFFC0001F) != 0x7100001F:
                    break
                chars[off] = (wc >> 10) & 0xFFF
                if (mod.w(b + 8) & 0xFF00001F) != 0x54000001:  # b.ne
                    break
                b += 12
            if len(chars) >= 4:
                ks = sorted(chars)
                needle = bytes(chars[k] for k in ks)
                nf = None
                for c in range(a + 8, bt, 4):
                    t = arm.bcond_target(mod.w(c), c)
                    if t is not None:
                        nf = t
                slot = None
                for c in range(a - 4, a - 40, -4):
                    l = arm.ldst_uimm(mod.w(c))
                    if l and l[3] and l[1] == 31 and l[4] == 8:
                        slot = l[2]
                        break
                out.append(dict(needle=needle.decode("latin1"), entry=hex(a), buf_reg="x%d" % ad[1], x9_off=ad[2],
                                found=hex(bt), not_found=hex(nf) if nf else None,
                                len_slot=hex(slot) if slot is not None else None, first_off=ks[0]))
                a = b
                continue
        a += 4
    return out


def find_tlv(mo):
    """__thread_vars descriptor thunk slot and __thread_data template (for the emulator)."""
    tv = mo.sect("__DATA", "__thread_vars")
    td = mo.sect("__DATA", "__thread_data")
    tb = mo.sect("__DATA", "__thread_bss")
    if not tv:
        return None
    return dict(thread_vars=hex(tv.addr), thread_vars_size=tv.size,
                thread_data=hex(td.addr) if td else None, thread_data_size=td.size if td else 0,
                thread_bss=hex(tb.addr) if tb else None, thread_bss_size=tb.size if tb else 0)


def find_traps(mod):
    """Crash traps: `mov x16,#0x29; svc #0` (dup) epilogues that end the thread (PC 0).
    Returns [dict(trap, func)]."""
    out = []
    for i in range(len(mod.W) - 1):
        if mod.W[i] == 0xD2800530 and mod.W[i + 1] == 0xD4000001:
            a = mod.lo + 4 * i
            out.append(dict(trap=hex(a), func=hex(mod.func_of(a) or 0)))
    return out


def find_hook_checks(mod):
    """Inline-hook (prologue) checks: the target is loaded from the GOT (`adrp; ldr xR,[xR,#got]`),
    its first words read with `ldp w8,w9,[xR]`, then compared against 0x58000050 / ADRP x16 /
    BR x16 / MOVZ masks (a `movk #0x5800, lsl #16` follows within 30 instructions).
    Returns [dict(site, func, api)]."""
    import re
    got = mod.mo.got_names()
    out = []
    ins = mod.insns
    adrp_ = {}
    regval = {}
    for k, (a, m, o) in enumerate(ins):
        if m == "adrp":
            adrp_[o.split(",")[0]] = int(o.split("#")[1], 16)
            continue
        mm = re.match(r"(x\d+), \[(x\d+), #(0x[0-9a-f]+|\d+)\]$", o)
        if m == "ldr" and mm and mm.group(2) in adrp_:
            t = adrp_[mm.group(2)] + int(mm.group(3), 0)
            if t in got:
                regval[mm.group(1)] = got[t].lstrip("_")
            continue
        mm = re.match(r"w\d+, w\d+, \[(x\d+)\]$", o)
        if m == "ldp" and mm:
            win = ins[k:k + 30]
            if any(x[1] == "movk" and "#0x5800, lsl #16" in x[2] for x in win):
                out.append(dict(site=hex(a), func=hex(mod.func_of(a) or 0), api=regval.get(mm.group(1), "?")))
    return out
