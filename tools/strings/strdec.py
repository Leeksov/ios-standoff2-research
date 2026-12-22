#!/usr/bin/env python3
"""Bulk decryptor for Warden's obfuscated strings (offline, Unicorn).

goldberg-style strings are XOR blobs in __TEXT,__const whose address is hidden behind
pointer-obfuscation helpers `helper(base, key) = base + uxth(f(key))` (~300 tiny functions
ending in `add x0, x0, wN, uxth; ret`). For every BL to such a helper, the surrounding
decode sequence is emulated (registers seeded from a static def-use pass, the blob address
forced to the `adrp+add` value in the same window) and the malloc'd plaintext captured.
A second pass emulates every `bl malloc` site for strings built without a helper.

    python3 tools/strings/strdec.py --framework UnityFramework -o data/maps/<tag>-strings.json
"""
import argparse
import bisect
import collections
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "common"))
from macho import MachO  # noqa: E402
import warden  # noqa: E402

from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ, UC_HOOK_MEM_UNMAPPED  # noqa: E402
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X28, UC_ARM64_REG_X29, UC_ARM64_REG_SP, UC_ARM64_REG_LR, UC_ARM64_REG_PC  # noqa: E402
import capstone  # noqa: E402

BR = {'b', 'bl', 'br', 'blr', 'ret', 'cbz', 'cbnz', 'tbz', 'tbnz', 'brk'}
DECOY_FIXED = ('cheating_detected', '/opt/application/config.ini', '/opt/application/logs/debug.log')


def isbr(i):
    return i.mnemonic in BR or i.mnemonic.startswith('b.')


class StringDecoder(object):
    def __init__(self, mo, rng=None, log=None):
        self.mo = mo
        self.lo, self.hi = rng or warden.warden_range(mo)
        self.log = log or (lambda *a: None)
        self.md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        self.code = mo.read(self.lo, self.hi - self.lo)
        self._dc = {}
        st = mo.sect("__TEXT", "__stubs")
        self.stublo, self.stubhi = st.addr, st.end
        self.malloc = {a for a in (mo.stub_by_name("_malloc"), mo.stub_by_name("_calloc")) if a}
        self.calloc = mo.stub_by_name("_calloc")
        self.memcpy = {a for a in (mo.stub_by_name("_memcpy"), mo.stub_by_name("_memmove")) if a}
        top = max(s.vmaddr + s.vmsize for s in mo.segments if s.name != "__PAGEZERO")
        self.image_top = top
        self.helpers = {}

    def dis1(self, a):
        r = self._dc.get(a)
        if r is None and a not in self._dc:
            if self.lo <= a < self.hi:
                b = self.code[a - self.lo:a - self.lo + 4]
            else:
                b = self.mo.read(a, 4)
            l = list(self.md.disasm(b, a))
            r = l[0] if l else None
            if self.lo <= a < self.hi:
                self._dc[a] = r
        return r

    # ---- step 1: helpers and their BL sites ----
    def find_helpers(self):
        ins = {}
        for a in range(self.lo, self.hi, 4):
            i = self.dis1(a)
            ins[a] = (i.mnemonic, i.op_str) if i else ('?', '')
        hs = set()
        for a, (m, o) in ins.items():
            if m == 'ret' and a - 4 in ins:
                pm, po = ins[a - 4]
                if pm == 'add' and po.startswith('x0, x0, ') and ('uxth' in po or po.startswith('x0, x0, x')):
                    s = a - 4
                    while s - 4 in ins and ins[s - 4][0] not in ('ret', 'b', 'brk') and a - s < 200:
                        s -= 4
                    hs.add(s)
        sites = collections.defaultdict(list)
        for a, (m, o) in ins.items():
            if m == 'bl':
                t = int(o[1:], 16)
                if t in hs:
                    sites[t].append(a)
        self.helpers = dict(sites)
        self.log("helpers: %d, sites: %d" % (len(self.helpers), sum(len(v) for v in self.helpers.values())))
        return self.helpers

    # ---- step 2: static def-use for callee-saved regs and x29 frame ----
    def _defs(self):
        DEFS = {'x%d' % i: ([], []) for i in range(19, 29)}
        X29 = ([], [])
        for a in range(self.lo, self.hi, 4):
            i = self.dis1(a)
            if i is None:
                continue
            ops = i.op_str.split(', ')
            if i.mnemonic == 'add' and ops[0] == 'x29' and len(ops) >= 3 and ops[1] == 'sp':
                b = int(ops[2][1:], 16)
                subs = 0
                c = a + 4
                for _ in range(6):
                    j = self.dis1(c)
                    c += 4
                    if j and j.mnemonic == 'sub' and j.op_str.startswith('sp, sp, #'):
                        v = j.op_str.split('#')[1]
                        sh = 12 if 'lsl #12' in j.op_str else 0
                        subs += int(v.split(',')[0], 16) << sh
                X29[0].append(a)
                X29[1].append(b + subs)
            regs = []
            if ops and ops[0] in DEFS and i.mnemonic not in ('str', 'stp', 'stur', 'strb', 'strh', 'sturb', 'cmp', 'cmn', 'tst', 'cbz', 'cbnz', 'tbz', 'tbnz', 'ldrb', 'ldr', 'ldur'):
                regs = [ops[0]]
            if i.mnemonic in ('ldp', 'ldr', 'ldur', 'ldrb', 'ldrsw'):
                regs = [r for r in ops[:2 if i.mnemonic == 'ldp' else 1] if r in DEFS]
            for r in regs:
                v = None
                if i.mnemonic == 'add' and len(ops) == 3 and ops[1] == 'sp' and ops[2].startswith('#'):
                    v = ('sp', int(ops[2][1:], 16))
                elif i.mnemonic == 'mov' and len(ops) == 2 and ops[1] == 'sp':
                    v = ('sp', 0)
                elif i.mnemonic == 'adrp':
                    v = ('abs', int(ops[1][1:], 16))
                elif (i.mnemonic == 'add' and len(ops) == 3 and ops[1] == r and ops[2].startswith('#') and DEFS[r][1]
                      and DEFS[r][1][-1] and DEFS[r][1][-1][0] == 'abs' and DEFS[r][0][-1] >= a - 64):
                    v = ('abs', DEFS[r][1][-1][1] + int(ops[2][1:], 16))
                DEFS[r][0].append(a)
                DEFS[r][1].append(v)
        self.DEFS, self.X29 = DEFS, X29

    def _reg_init(self, bl):
        regs = {}
        for r, (al, vl) in self.DEFS.items():
            k = bisect.bisect_left(al, bl) - 1
            regs[r] = vl[k] if k >= 0 else None
        k = bisect.bisect_left(self.X29[0], bl) - 1
        return regs, (self.X29[1][k] if k >= 0 else None)

    def _expect_blob(self, bl):
        a = bl
        pages = {}
        seq = []
        for k in range(40):
            a -= 4
            i = self.dis1(a)
            if i is None or (isbr(i) and k > 0):
                break
            seq.append(i)
        seq.reverse()
        val = None
        for i in seq:
            ops = i.op_str.split(', ')
            if i.mnemonic == 'adrp':
                pages[ops[0]] = int(ops[1][1:], 16)
            elif i.mnemonic == 'add' and len(ops) == 3 and ops[1] in pages and ops[2].startswith('#') and ops[0] == ops[1]:
                val = pages[ops[1]] + int(ops[2][1:], 16)
        return val

    def _find_start(self, bl, mode):
        a = bl
        k = 0
        while k < (120 if mode == 'malloc' else 60):
            i = self.dis1(a - 4)
            if i is None:
                break
            if mode == 'malloc' and i.mnemonic == 'bl' and int(i.op_str[1:], 16) in self.helpers:
                a -= 4
                k += 1
                continue
            if isbr(i) or i.mnemonic in ('ret',):
                break
            a -= 4
            k += 1
        return a

    # ---- step 3: emulation ----
    def _setup(self):
        mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        size = (self.image_top + 0xFFF) & ~0xFFF
        mu.mem_map(0, size)
        for s in self.mo.segments:
            if s.name in ("__PAGEZERO", "__LINKEDIT") or not s.filesize:
                continue
            mu.mem_write(s.vmaddr, bytes(self.mo.raw[self.mo.base + s.fileoff:self.mo.base + s.fileoff + s.filesize]))
        self.STK = 0x7F0000000
        mu.mem_map(self.STK, 0x100000)
        self.HEAP = 0x7E0000000
        mu.mem_map(self.HEAP, 0x100000)
        mu.hook_add(UC_HOOK_CODE, self._hook_code)
        mu.hook_add(UC_HOOK_MEM_WRITE, self._hook_w)
        mu.hook_add(UC_HOOK_MEM_READ, self._hook_r)
        mu.hook_add(UC_HOOK_MEM_UNMAPPED, self._hook_unmapped)
        self.mu = mu

    def _hook_unmapped(self, uc, acc, a, sz, v, ud):
        try:
            uc.mem_map(a & ~0xFFF, 0x1000)
            return True
        except UcError:
            return False

    def _hook_w(self, uc, acc, a, sz, v, ud):
        st = self.st
        for buf, n in st['mallocs']:
            if buf <= a < buf + n:
                st['wr'].setdefault(buf, set()).update(range(a, a + sz))
        if 'blob' in st and self.STK <= a < self.STK + 0x100000:
            st['stkw'].append((a, sz, v))

    def _hook_r(self, uc, acc, a, sz, v, ud):
        st = self.st
        if 'blob' in st and a < self.image_top and not (self.stublo <= a < self.stubhi) and abs(a - st['blob']) < 0x400:
            st['reads'].append((a, sz))

    def _hook_code(self, uc, a, sz, ud):
        st = self.st
        mode = self.mode
        st['n'] += 1
        if st['n'] > st['max']:
            uc.emu_stop()
            st['why'] = 'max'
            return
        if self.stublo <= a < self.stubhi:
            lr = uc.reg_read(UC_ARM64_REG_LR)
            if a in self.malloc:
                n = uc.reg_read(UC_ARM64_REG_X0)
                if a == self.calloc:
                    n = n * uc.reg_read(UC_ARM64_REG_X1)
                buf = self.HEAP + st['hp']
                st['hp'] += (n + 0x1F) & ~0xF
                if st['hp'] > 0xF0000 or n > 0x10000:
                    uc.emu_stop()
                    st['why'] = 'bigmalloc'
                    return
                uc.mem_write(buf, b'\0' * n)
                st['mallocs'].append([buf, n])
                st['post_malloc'] = 1
                uc.reg_write(UC_ARM64_REG_X0, buf)
            elif a in self.memcpy:
                x0, x1, x2 = [uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2)]
                if x2 < 0x100000:
                    uc.mem_write(x0, bytes(uc.mem_read(x1, x2)))
                    if x2:
                        self._hook_w(uc, 0, x0, x2, 0, None)
            else:
                st['calls'].append(hex(a))
                uc.reg_write(UC_ARM64_REG_X0, 0)
            uc.reg_write(UC_ARM64_REG_PC, lr)
            return
        if a == st['bl'] + 4 and 'blob' not in st:
            x0 = uc.reg_read(UC_ARM64_REG_X0)
            st['emu_blob'] = x0
            if st['expect'] is not None and x0 != st['expect']:
                uc.reg_write(UC_ARM64_REG_X0, st['expect'])
                x0 = st['expect']
                st['overridden'] = 1
            st['blob'] = x0
        i = self.dis1(a)
        if i is None:
            uc.emu_stop()
            st['why'] = 'undecodable'
            return
        if mode == 'malloc':
            if 'blob' not in st:
                st['blob'] = 0
        elif a == st['bl']:
            st['key'] = uc.reg_read(UC_ARM64_REG_X1)
            st['base'] = uc.reg_read(UC_ARM64_REG_X0)
            return
        if 'blob' in st and isbr(i) and (mode != 'malloc' or st['mallocs'] or i.mnemonic in ('b', 'brk')):
            if i.mnemonic == 'bl':
                t = int(i.op_str[1:], 16)
                if t in self.malloc or (self.stublo <= t < self.stubhi):
                    return
                if t in self.helpers and mode == 'malloc' and not st['mallocs']:
                    return
                if t in self.helpers:
                    uc.emu_stop()
                    st['why'] = 'nexthelper'
                    return
                uc.emu_stop()
                st['why'] = 'bl ' + hex(t)
                return
            if i.mnemonic in ('ret', 'br', 'blr', 'brk'):
                uc.emu_stop()
                st['why'] = i.mnemonic
                return
            if st['mallocs']:
                if st['post_malloc'] == 1 and i.mnemonic == 'cbz':
                    st['post_malloc'] = 2
                buf, n = st['mallocs'][-1]
                w = st['wr'].get(buf, set())
                if len(w) >= n:
                    uc.emu_stop()
                    st['why'] = 'filled'
                    return
            elif st['n_after'] > 300:
                uc.emu_stop()
                st['why'] = 'nomalloc'
                return
        if 'blob' in st:
            st['n_after'] += 1

    def emulate(self, mode):
        self.mode = mode
        if not self.helpers:
            self.find_helpers()
        if not hasattr(self, 'DEFS'):
            self._defs()
        if not hasattr(self, 'mu'):
            self._setup()
        mu = self.mu
        if mode == 'malloc':
            allsites = []
            for a in range(self.lo, self.hi, 4):
                w = int.from_bytes(self.code[a - self.lo:a - self.lo + 4], 'little')
                if (w & 0xFC000000) == 0x94000000:
                    off = w & 0x3FFFFFF
                    off = off - (1 << 26) if off & (1 << 25) else off
                    if a + off * 4 in self.malloc:
                        allsites.append((0, a))
        else:
            allsites = [(h, s) for h, v in self.helpers.items() for s in v]
        allsites.sort(key=lambda x: x[1])
        out = []
        for n, (h, bl) in enumerate(allsites):
            start = self._find_start(bl, mode)
            self.st = st = dict(expect=self._expect_blob(bl) if mode != 'malloc' else None, n=0, max=3000, bl=bl, start=start,
                                mallocs=[], wr={}, calls=[], hp=0, post_malloc=0, n_after=0, stkw=[], reads=[])
            for r in range(UC_ARM64_REG_X0, UC_ARM64_REG_X28 + 1):
                mu.reg_write(r, 0)
            SP = self.STK + 0x40000
            mu.reg_write(UC_ARM64_REG_SP, SP)
            mu.reg_write(UC_ARM64_REG_LR, 0)
            regs, x29 = self._reg_init(bl)
            mu.reg_write(UC_ARM64_REG_X29, SP + (x29 if x29 is not None else 0x60000))
            for nm, v in regs.items():
                if v is not None:
                    mu.reg_write(UC_ARM64_REG_X0 + int(nm[1:]), SP + v[1] if v[0] == 'sp' else v[1])
            mu.mem_write(self.STK, b'\0' * 0x100000)
            try:
                mu.emu_start(start, 0xFFFFFFFF00, count=4000)
            except UcError as e:
                st['why'] = 'err:' + str(e)
            rec = dict(site=hex(bl), helper=hex(h), start=hex(start), blob=hex(st.get('blob', 0)),
                       key=hex(st.get('key', 0) or 0), why=st.get('why'), overridden=st.get('overridden', 0))
            if st['reads']:
                lo = min(a for a, s in st['reads'])
                hi = max(a + s for a, s in st['reads'])
                rec['blob_lo'] = hex(lo)
                rec['blob_len'] = hi - lo
            if not st['mallocs'] and st['stkw']:
                mem = {}
                for a_, sz_, v_ in st['stkw']:
                    for k_ in range(sz_):
                        mem[a_ + k_] = (v_ >> (8 * k_)) & 0xFF
                runs = []
                cur = []
                for a_ in sorted(mem):
                    if cur and a_ != cur[-1] + 1:
                        runs.append(cur)
                        cur = []
                    cur.append(a_)
                if cur:
                    runs.append(cur)
                best = max(runs, key=len)
                b = bytes(mem[a_] for a_ in best)
                x2 = mu.reg_read(UC_ARM64_REG_X2)
                x1 = mu.reg_read(UC_ARM64_REG_X1)
                if best[0] == x1 and 0 < x2 <= len(b):
                    b = b[:x2]
                rec.update(stack=1, len=len(b), hex=b.hex(), text=b.decode('latin1'))
            if st['mallocs']:
                buf, n_ = st['mallocs'][0]
                b = bytes(mu.mem_read(buf, n_))
                rec.update(len=n_, hex=b.hex(), text=b.decode('latin1'), filled=len(st['wr'].get(buf, ())))
            out.append(rec)
            if n % 500 == 0:
                self.log("%s pass: %d/%d" % (mode, n, len(allsites)))
        return out

    @staticmethod
    def build(helper_raw, malloc_raw):
        def pf(t):
            t = t.rstrip("\x00")
            return sum(32 <= ord(c) < 127 or c in "\n\t" for c in t) / max(1, len(t))

        def pr(t):
            return pf(t) == 1.0
        byblob = collections.defaultdict(list)
        for x in helper_raw:
            if 'text' in x:
                byblob[x['blob']].append(x)
        best = {}
        for b, xs in byblob.items():
            g = [x for x in xs if pr(x['text']) and len(x['text']) > 0]
            if g:
                best[b] = collections.Counter(x['text'] for x in g).most_common(1)[0][0]
        out = []
        stats = collections.Counter()
        for x in helper_raw:
            if 'text' not in x:
                continue
            b = x['blob']
            t = x['text']
            if pr(t) and t:
                st = 'ok'
            elif b in best and len(best[b]) == len(t) and pf(t) > 0.8:
                t = best[b]
                st = 'ok(fixed-from-other-site)'
            elif pf(t) > 0.85:
                st = 'partial'
            else:
                st = 'non-string/undecoded'
            stats[st] += 1
            if st == 'non-string/undecoded':
                continue
            out.append(dict(use_site=x['site'], helper=x['helper'], blob_addr=b, len=len(t), plaintext=t, status=st,
                            via='stack' if x.get('stack') else 'heap'))
        seen = {o['plaintext'] for o in out}
        for x in malloc_raw:
            t = x.get('text', '')
            if len(t.rstrip('\x00')) >= 3 and pf(t) == 1.0 and x['why'] != 'ret':
                out.append(dict(use_site=x['site'], helper=None, blob_addr=x.get('blob_lo'), len=len(t), plaintext=t,
                                status='ok(malloc-site pass)' if t not in seen else 'ok(dup,malloc-site pass)', via='malloc-site'))
        for o in out:
            o['decoy'] = bool(re.match(r'^[A-Za-z0-9]{40,}', o['plaintext'])) or o['plaintext'] in DECOY_FIXED
        return out, stats


def summarize(entries):
    real = collections.OrderedDict()
    for o in sorted(entries, key=lambda o: int(o['use_site'], 16)):
        if o['decoy'] or not o['status'].startswith('ok'):
            continue
        t = o['plaintext'].rstrip('\x00')
        real.setdefault(t, []).append(o['use_site'])
    decoys = {o['plaintext'] for o in entries if o['decoy']}
    return dict(unique_real=len(real), unique_decoys=len(decoys), sites=len(entries),
                strings=[dict(text=t, sites=v[:8], nsites=len(v)) for t, v in real.items()])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--framework", required=True, help="path to UnityFramework")
    ap.add_argument("-o", "--out", help="write the full per-site list (JSON)")
    ap.add_argument("--summary", help="write the unique-string summary (JSON)")
    ap.add_argument("--raw-dir", help="also keep raw emulation records here")
    ap.add_argument("-q", "--quiet", action="store_true")
    a = ap.parse_args()
    log = (lambda *x: None) if a.quiet else (lambda *x: print(*x, file=sys.stderr))
    mo = MachO(a.framework)
    sd = StringDecoder(mo, log=log)
    hr = sd.emulate('helper')
    mr = sd.emulate('malloc')
    if a.raw_dir:
        os.makedirs(a.raw_dir, exist_ok=True)
        json.dump(hr, open(os.path.join(a.raw_dir, 'helper_raw.json'), 'w'), indent=0)
        json.dump(mr, open(os.path.join(a.raw_dir, 'malloc_raw.json'), 'w'), indent=0)
    out, stats = StringDecoder.build(hr, mr)
    summ = summarize(out)
    log("stats %s; sites %d; unique real %d; unique decoys %d" % (dict(stats), len(out), summ['unique_real'], summ['unique_decoys']))
    if a.out:
        json.dump(out, open(a.out, 'w'), indent=1)
    if a.summary:
        json.dump(summ, open(a.summary, 'w'), indent=1)
    if not a.out and not a.summary:
        for s in summ['strings']:
            print("%-40r %s" % (s['text'], " ".join(s['sites'][:4])))


if __name__ == "__main__":
    main()
