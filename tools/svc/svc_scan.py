#!/usr/bin/env python3
"""Find every direct `svc #0` in the Warden module and recover its syscall number.

The number is obfuscated: `x16 = *(u32 *)(rodata + uxth(helper(key)))`, with the base often
spilled to the stack far from the site. Recovery, in order of preference:
  1. dyn     - numbers observed in the emulator (`--dyn`, lines "<svc addr> <SYS_name|number>")
  2. static  - Unicorn from the basic-block start (pass 1), then from a wider window (pass 2)
  3. branch  - Unicorn from the start of each block that branches into the site's block
  4. inferred- sites sharing (helper, key) with a resolved site get its number
Sites whose x16 resolves to 41 (dup) sit in the crash-trap epilogues and are never reached.

    python3 tools/svc/svc_scan.py --framework UnityFramework -o data/maps/<tag>-svc.json
    python3 tools/svc/svc_scan.py --framework UnityFramework --compare data/svc_numbers.json
"""
import argparse
import collections
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "common"))
from macho import MachO  # noqa: E402
import arm  # noqa: E402
import warden  # noqa: E402
from uemu import Mini  # noqa: E402

SYSCALLS = {0: 'syscall(indirect)', 3: 'read', 4: 'write', 5: 'open', 6: 'close', 10: 'unlink', 20: 'getpid',
            26: 'ptrace', 33: 'access', 37: 'kill', 39: 'getppid', 41: 'dup', 97: 'socket', 98: 'connect',
            169: 'csops', 199: 'lseek', 202: 'sysctl', 220: 'getattrlist', 274: 'sysctlbyname',
            338: 'stat64', 339: 'fstat64', 340: 'lstat64', 344: 'getdirentries64', 347: 'getfsstat64'}
BRANCH = {'b', 'br', 'blr', 'ret', 'cbz', 'cbnz', 'tbz', 'tbnz', 'brk', 'svc', 'udf'}


def isbranch(m):
    return m in BRANCH or m.startswith('b.')


class SvcScanner(object):
    def __init__(self, mo, rng=None):
        self.mo = mo
        self.lo, self.hi = rng or warden.warden_range(mo)
        self.code = mo.read(self.lo, self.hi - self.lo)
        self.W = struct.unpack_from("<%dI" % (len(self.code) // 4), self.code)
        self.D = arm.Disasm(mo)
        self.mini = Mini(mo)
        self.mini.svc = None

    def w(self, a):
        return self.W[(a - self.lo) // 4]

    def sites(self):
        return [self.lo + 4 * i for i, w in enumerate(self.W) if w == 0xD4000001]

    def block_start(self, a, limit=64):
        s = a
        for _ in range(limit):
            m, _o = self.D.one(s - 4)
            if m == '?' or isbranch(m):
                break
            s -= 4
        return s

    def emu(self, s, a, count):
        e = self.mini
        e.reset()
        ok = e.run(s, a, count=count)
        if ok:
            return e.reg(16) & 0xFFFFFFFF
        return None

    @staticmethod
    def good(v):
        return v is not None and 0 < v < 600

    def helper_key(self, a):
        ins = self.D.range(a - 160, a + 4)
        h = key = None
        for i in range(len(ins) - 1, -1, -1):
            x = ins[i]
            if x[1] == 'svc' and x[0] != a:
                break
            if x[1] == 'bl':
                h = int(x[2].lstrip('#'), 16)
                val = None
                for y in ins[max(0, i - 14):i]:
                    if y[2].startswith(('x8, #', 'w8, #')) and y[1] in ('mov', 'movk'):
                        parts = [p.strip() for p in y[2].split(',')]
                        imm = arm.imm_of(parts[1]) & 0xFFFFFFFFFFFFFFFF
                        if y[1] == 'mov':
                            val = imm
                        else:
                            sh = int(parts[2].split('#')[1]) if len(parts) > 2 else 0
                            val = ((val or 0) & ~(0xFFFF << sh)) | ((imm & 0xFFFF) << sh)
                key = val
                break
        return h, key

    def far_key(self, a, back=3000):
        """x1 of the helper call comes from `str xR,[sp,#n] ... ldr x1,[sp,#n]` with xR defined
        far earlier by a mov/movk chain: return (R, value, def addr)."""
        ins = self.D.range(a - 120, a)
        reg = None
        for i in range(len(ins) - 1, 0, -1):
            m, o = ins[i][1], ins[i][2]
            if m == 'ldr' and o.startswith('x1, [sp, #'):
                slot = o.split('[', 1)[1]
                for j in range(i - 1, max(0, i - 6), -1):
                    if ins[j][1] == 'str' and ins[j][2].endswith('[' + slot) and ins[j][2].startswith('x'):
                        reg = ins[j][2].split(',')[0]
                        break
                break
        if not reg or reg in ('x8', 'x9', 'xzr'):
            return None
        rn = int(reg[1:])
        win = self.D.range(max(self.lo, a - 4 * back), a)
        # walk backwards: collect the chain ending at the last write to reg
        val, at, parts = None, None, []
        for x in reversed(win):
            ops = [t.strip() for t in x[2].split(',')]
            if not ops or ops[0] not in (reg, 'w' + reg[1:]):
                continue
            if x[1] == 'movk':
                parts.append(x)
                continue
            if x[1] in ('mov', 'movz', 'movn') and len(ops) == 2 and ops[1].startswith('#'):
                val = arm.imm_of(ops[1]) & 0xFFFFFFFFFFFFFFFF
                at = x[0]
                for y in reversed(parts):
                    p = [t.strip() for t in y[2].split(',')]
                    sh = int(p[2].split('#')[1]) if len(p) > 2 else 0
                    val = (val & ~(0xFFFF << sh)) | ((arm.imm_of(p[1]) & 0xFFFF) << sh)
                break
            if parts:
                break
            if x[1] in ('ldr', 'ldp', 'add', 'sub', 'eor', 'orr', 'and', 'mul', 'madd', 'lsl', 'lsr', 'csel', 'bl'):
                return None
        if val is None:
            return None
        return rn, val, at

    def branch_sources(self, target):
        out = []
        for i, w in enumerate(self.W):
            pc = self.lo + 4 * i
            t = arm.b_target(w, pc)
            if t is None:
                t = arm.bcond_target(w, pc)
            if t == target:
                out.append(pc)
        return out

    def is_trap_tail(self, a):
        """x16 = 41 set by `mov x16,#0x29` right before: crash-trap epilogue."""
        m, o = self.D.one(a - 4)
        return m == 'mov' and o.replace(' ', '') == 'x16,#0x29'

    def scan(self, dyn=None, log=None):
        log = log or (lambda *x: None)
        rows = []
        for a in self.sites():
            s = self.block_start(a)
            v = self.emu(s, a, 4000)
            how = 'static' if self.good(v) else None
            if not how:
                for back in range(20, 400, 4):
                    v2 = self.emu(a - 4 * back, a, 20000)
                    if self.good(v2):
                        v, how = v2, 'static-wide'
                        break
            h, key = self.helper_key(a)
            rows.append(dict(addr=hex(a), block=hex(s), helper=hex(h) if h else None,
                             key=hex(key) if key is not None else None,
                             static=v if how else None, how=how))
        log("pass 1/2: %d/%d resolved" % (sum(1 for r in rows if r['static']), len(rows)))
        # branch sources for the rest
        for r in rows:
            if r['static']:
                continue
            a = int(r['addr'], 16)
            for src in self.branch_sources(int(r['block'], 16)):
                s = self.block_start(src)
                v = self.emu(s, a, 20000)
                if self.good(v):
                    r['static'], r['how'] = v, 'branch-source %#x' % src
                    break
        # key register spilled through the stack and defined far away: seed it
        for r in rows:
            if r['static']:
                continue
            a = int(r['addr'], 16)
            seed = self.far_key(a)
            if seed:
                reg, val, at = seed
                e = self.mini
                e.reset()
                e.set(reg, val)
                if e.run(int(r['block'], 16), a, count=4000) and self.good(e.reg(16) & 0xFFFFFFFF):
                    r['static'] = e.reg(16) & 0xFFFFFFFF
                    r['how'] = 'seeded x%d=%#x (def %#x)' % (reg, val, at)
                    r['key'] = hex(val)
        dyn = dyn or {}
        for r in rows:
            r['dyn'] = dyn.get(r['addr'])
        grp = collections.defaultdict(set)
        for r in rows:
            v = r['dyn'] or r['static']
            if r['helper'] and r['key'] and v:
                grp[(r['helper'], r['key'])].add(v)
        for r in rows:
            v = r['dyn'] or r['static']
            if not v and r['helper'] and r['key'] and len(grp.get((r['helper'], r['key']), ())) == 1:
                r['inferred'] = list(grp[(r['helper'], r['key'])])[0]
                r['how'] = 'inferred(helper,key)'
            r['final'] = r['dyn'] or r.get('inferred') or r['static']
            if r['dyn'] and r['static'] and r['dyn'] != r['static']:
                r['note'] = 'static disagrees with dyn'
            f = r['final']
            if f == 41 and self.is_trap_tail(int(r['addr'], 16)):
                r['name'] = 'dup(decoy, unreachable)'
            else:
                r['name'] = SYSCALLS.get(f, '?') if f is not None else None
        return rows


def load_dyn(path):
    names = {v: k for k, v in SYSCALLS.items()}
    out = {}
    for l in open(path):
        p = l.split()
        if len(p) < 2:
            continue
        a = int(p[0], 16)
        n = p[1].replace('SYS_', '')
        v = int(n) if n.isdigit() else names.get(n)
        if v is None:
            continue
        # the emulator logs the PC after the svc; accept both conventions
        out[hex(a)] = v
        out.setdefault(hex(a - 4), v)
    return out


def compare(rows, ref_path):
    ref = {r['addr']: r for r in json.load(open(ref_path))}
    agree = differ = missing = 0
    diffs = []
    for r in rows:
        x = ref.get(r['addr'])
        if x is None:
            missing += 1
            continue
        if r['final'] == x['final']:
            agree += 1
        else:
            differ += 1
            diffs.append((r['addr'], r['final'], x['final'], r.get('how')))
    return dict(sites=len(rows), reference=len(ref), agree=agree, differ=differ, not_in_reference=missing,
                differences=diffs[:40])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--framework", required=True)
    ap.add_argument("--dyn", help="emulator-observed svc numbers, lines '<addr> <SYS_name>'")
    ap.add_argument("-o", "--out")
    ap.add_argument("--compare", help="reference svc table (e.g. data/svc_numbers.json)")
    a = ap.parse_args()
    mo = MachO(a.framework)
    sc = SvcScanner(mo)
    rows = sc.scan(load_dyn(a.dyn) if a.dyn else None, log=lambda *x: print(*x, file=sys.stderr))
    c = collections.Counter((r['final'], r['name']) for r in rows)
    print("svc sites: %d" % len(rows))
    for (v, n), k in c.most_common():
        print("  %4s %-26s %d" % (v, n, k))
    print("unresolved: %s" % [r['addr'] for r in rows if not r['final']])
    if a.out:
        json.dump(rows, open(a.out, "w"), indent=1)
    if a.compare:
        print(json.dumps(compare(rows, a.compare), indent=1))


if __name__ == "__main__":
    main()
