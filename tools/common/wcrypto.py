"""Warden report / challenge crypto.

    report  = Base64( [R] || AES-256-CBC(key, iv, PKCS7(outer)) )   R: 1 random byte, CR responses only
    outer   = {"A": "<inner JSON as a string>", "B": FNV-1a-64(A)}   (basis 0x34713134B27E17BE)
    strings = V1 nibble stream cipher (state 0xA4, xor 0x5F/0xB0/0x29)
    u64     = ROR64(x ^ 0x23FE0D2357ECF7A2, 22)

Every constant can be re-located in a new UnityFramework (`locate_*`), so nothing here is
tied to one build; `Params.from_build(json)` / `Params.from_framework(path)` pick them up.
"""
import base64
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

M64 = 0xFFFFFFFFFFFFFFFF
FNV_PRIME = 0x100000001B3
DEFAULTS = dict(
    v1=dict(init=0xA4, k1=0x5F, k2=0xB0, k3=0x29),
    u64=dict(mask=0x23FE0D2357ECF7A2, ror=22),
    fnv=dict(basis=0x34713134B27E17BE, prime=FNV_PRIME),
)


def _rol8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _ror8(x, n):
    return ((x >> n) | (x << (8 - n))) & 0xFF


def rev32(b):
    return b"".join(b[i:i + 4][::-1] for i in range(0, len(b), 4))


class Params(object):
    def __init__(self, key=None, iv=None, v1=None, u64=None, fnv=None):
        self.key, self.iv = key, iv
        self.v1p = dict(DEFAULTS["v1"], **(v1 or {}))
        self.u64p = dict(DEFAULTS["u64"], **(u64 or {}))
        self.fnvp = dict(DEFAULTS["fnv"], **(fnv or {}))

    # ---- construction ----
    @classmethod
    def from_build(cls, build_json, framework=None):
        """build_json: dict or path to data/build/<tag>.json. The key/IV bytes are stored there."""
        if not isinstance(build_json, dict):
            with open(build_json) as f:
                build_json = json.load(f)
        c = build_json["crypto"]
        key = bytes.fromhex(c["aes_key"]) if c.get("aes_key") else None
        iv = bytes.fromhex(c["aes_iv"]) if c.get("aes_iv") else None
        if (key is None or iv is None) and framework:
            from macho import MachO
            mo = MachO(framework)
            key = rev32(mo.read(int(c["aes_key_va"], 16), 32))
            iv = mo.read(int(c["aes_iv_va"], 16), 16)
        v1 = {k: int(v, 16) if isinstance(v, str) else v for k, v in c.get("v1", {}).items() if k in DEFAULTS["v1"]}
        u64 = c.get("u64", {})
        u64 = dict(mask=int(u64["mask"], 16), ror=u64["ror"]) if u64 else None
        fnv = c.get("fnv", {})
        fnv = dict(basis=int(fnv["basis"], 16), prime=int(fnv.get("prime", hex(FNV_PRIME)), 16)) if fnv else None
        return cls(key, iv, v1, u64, fnv)

    @classmethod
    def from_framework(cls, path):
        from macho import MachO
        mo = MachO(path)
        loc = locate_all(mo)
        return cls(bytes.fromhex(loc["aes_key"]), bytes.fromhex(loc["aes_iv"]),
                   {k: int(v, 16) for k, v in loc["v1"].items() if k in DEFAULTS["v1"]},
                   dict(mask=int(loc["u64"]["mask"], 16), ror=loc["u64"]["ror"]),
                   dict(basis=int(loc["fnv"]["basis"], 16), prime=int(loc["fnv"]["prime"], 16)))

    # ---- V1 ----
    def v1enc(self, b):
        if isinstance(b, str):
            b = b.encode()
        p = self.v1p
        st = p["init"]
        o = []
        for c in b:
            x = _rol8(_rol8(_rol8(c ^ st, 1) ^ p["k1"], 3) ^ p["k2"], 3)
            st = x
            y = _ror8(x ^ p["k3"], 1)
            o.append(chr(0x20 | (y >> 4)) + chr(0x20 | (y & 15)))
        return "".join(o)

    def v1dec(self, s):
        p = self.v1p
        st = p["init"]
        out = bytearray()
        for i in range(0, len(s) - 1, 2):
            y = ((ord(s[i]) & 0xF) << 4) | (ord(s[i + 1]) & 0xF)
            x = _rol8(y, 1) ^ p["k3"]
            c = _ror8(_ror8(_ror8(x, 3) ^ p["k2"], 3) ^ p["k1"], 1) ^ st
            out.append(c)
            st = x
        return bytes(out)

    @staticmethod
    def looks_v1(s):
        return isinstance(s, str) and len(s) % 2 == 0 and all(0x20 <= ord(c) <= 0x2F for c in s)

    # ---- u64 ----
    def obf(self, x):
        r = self.u64p["ror"]
        v = (x ^ self.u64p["mask"]) & M64
        return ((v >> r) | (v << (64 - r))) & M64

    def deobf(self, v):
        r = self.u64p["ror"]
        v &= M64
        return (((v << r) | (v >> (64 - r))) & M64) ^ self.u64p["mask"]

    # ---- FNV ----
    def fnv(self, b):
        if isinstance(b, str):
            b = b.encode()
        h = self.fnvp["basis"]
        p = self.fnvp["prime"]
        for c in b:
            h = ((h ^ c) * p) & M64
        return h

    # ---- AES envelope ----
    def _aes(self):
        from Crypto.Cipher import AES
        if not self.key or not self.iv:
            raise ValueError("AES key/IV unknown: pass --framework or --build")
        return AES.new(self.key, AES.MODE_CBC, self.iv)

    def encrypt(self, pt, prefix=None):
        if isinstance(pt, str):
            pt = pt.encode()
        n = 16 - len(pt) % 16
        ct = self._aes().encrypt(pt + bytes([n]) * n)
        if prefix is not None:
            ct = bytes([prefix & 0xFF]) + ct
        return base64.b64encode(ct).decode()

    def decrypt(self, b64):
        """-> (plaintext, prefix byte or None). Accepts FP output (no prefix) and CR responses
        (one leading random byte, so len % 16 == 1)."""
        raw = base64.b64decode(b64.strip())
        prefix = None
        if len(raw) % 16 == 1:
            prefix, raw = raw[0], raw[1:]
        pt = self._aes().decrypt(raw)
        if pt and 0 < pt[-1] <= 16 and pt.endswith(bytes([pt[-1]]) * pt[-1]):
            pt = pt[:-pt[-1]]
        return pt, prefix

    def wrap(self, inner, prefix=None):
        """inner: str (JSON text) -> base64 envelope {"A": inner, "B": fnv(inner)}"""
        outer = json.dumps({"A": inner, "B": self.fnv(inner)}, separators=(",", ":"))
        return self.encrypt(outer, prefix)

    def unwrap(self, b64):
        """-> dict(inner=<parsed inner JSON>, inner_text, fnv, fnv_ok, prefix)"""
        pt, prefix = self.decrypt(b64)
        outer = json.loads(pt)
        inner_text = outer["A"]
        return dict(inner=json.loads(inner_text), inner_text=inner_text, fnv=outer.get("B"),
                    fnv_ok=self.fnv(inner_text) == outer.get("B"), prefix=prefix)

    def challenge(self, request):
        """Server side: ReportRequest (dict or JSON text) -> challenge `arg` (base64)."""
        if not isinstance(request, str):
            request = json.dumps(request, separators=(",", ":"))
        return self.wrap(request)

    def decode_values(self, v):
        """Recursively decode a Warden inner JSON: V1 strings -> text, ints -> deobfuscated."""
        if isinstance(v, dict):
            return {k: self.decode_values(x) for k, x in v.items()}
        if isinstance(v, list):
            return [self.decode_values(x) for x in v]
        if isinstance(v, bool):
            return v
        if isinstance(v, int):
            return self.deobf(v)
        if isinstance(v, str) and self.looks_v1(v):
            b = self.v1dec(v)
            try:
                return b.decode()
            except UnicodeDecodeError:
                return "hex:" + b.hex()
        return v


# ---------------------------------------------------------------------------
# Locators: find the constants in a UnityFramework by code shape.
# ---------------------------------------------------------------------------
def _warden_range(mo):
    from warden import warden_range
    return warden_range(mo)


def locate_aes(mo, lo=None, hi=None):
    """AES-256 key schedule: `mov wN,#0xe; strb wN,[x0,#0xf0]` (14 rounds) followed by
    `adrp xP; ldr q0,[xP,#k]; adrp; ldr q1,[..,#k+16]` -> key VA (stored as LE words, REV32).
    IV: the cipher call `adrp x1; add x1,#iv; ...; mov w2,#0x10; adrp x3,<T-table>`."""
    import arm
    if lo is None:
        lo, hi = _warden_range(mo)
    buf = mo.read(lo, hi - lo)
    n = (hi - lo) // 4
    W = struct.unpack_from("<%dI" % n, buf)
    keys, ivs = {}, {}
    for i in range(n - 1):
        w = W[i]
        # mov wN,#0xe = 0x528001C0|N ; strb wN,[x0,#0xf0] = 0x3903C000|N
        if (w & 0xFFFFFFE0) == 0x528001C0 and (W[i + 1] & 0xFFFFFFFF) == (0x3903C000 | (w & 31)):
            pages = {}
            qs = []
            for j in range(i + 2, min(i + 12, n)):
                a = arm.adrp(W[j], lo + 4 * j)
                if a:
                    pages[a[0]] = a[1]
                    continue
                l = arm.ldst_uimm(W[j])
                if l and l[4] == 16 and l[3] and l[1] in pages:
                    qs.append(pages[l[1]] + l[2])
            if len(qs) >= 2 and qs[1] == qs[0] + 16:
                keys[qs[0]] = lo + 4 * i
        # mov w2,#0x10 = 0x52800202
        if w == 0x52800202:
            x1 = None
            pages = {}
            for j in range(max(0, i - 6), i):
                a = arm.adrp(W[j], lo + 4 * j)
                if a:
                    pages[a[0]] = a[1]
                ad = arm.add_imm(W[j])
                if ad and ad[0] == 1 and ad[1] in pages:
                    x1 = pages[ad[1]] + ad[2]
            x3 = None
            for j in range(i + 1, min(i + 4, n)):
                a = arm.adrp(W[j], lo + 4 * j)
                if a and a[0] == 3:
                    x3 = a
            if x1 is not None and x3 is not None:
                ivs.setdefault(x1, []).append(lo + 4 * i)
    if len(keys) != 1:
        raise RuntimeError("AES key schedule not found uniquely: %s" % [hex(k) for k in keys])
    kva, ksite = list(keys.items())[0]
    if not ivs:
        raise RuntimeError("AES IV load not found")
    iva = max(ivs, key=lambda k: len(ivs[k]))
    return dict(aes_key_va=hex(kva), aes_key_site=hex(ksite), aes_key=rev32(mo.read(kva, 32)).hex(),
                aes_iv_va=hex(iva), aes_iv_sites=[hex(x) for x in ivs[iva]], aes_iv=mo.read(iva, 16).hex())


def locate_v1(insns):
    """V1 encoder loops are inlined: `mov wS,#init; mov w?,#1; mov wA,#k1; mov wB,#k2; mov wC,#k3`
    then `eor w, byte, wS; ubfx/orr (rol1); eor wA; (rol3); eor wB; (rol3); ...; eor wC`.
    Returns the constants of the most frequent loop shape."""
    import arm
    from collections import Counter
    shapes = Counter()
    sites = {}
    n = len(insns)
    for i in range(n):
        a, m, o = insns[i]
        if m != "eor" or not o.startswith("w"):
            continue
        ops = [x.strip() for x in o.split(",")]
        if len(ops) != 3:
            continue
        # look back for the mov block defining ops[2]
        consts = {}
        for j in range(max(0, i - 40), i):
            aj, mj, oj = insns[j]
            pj = [x.strip() for x in oj.split(",")]
            if mj == "mov" and len(pj) == 2 and pj[1].startswith("#") and pj[0].startswith("w"):
                consts[pj[0]] = arm.imm_of(pj[1]) & 0xFF
        if ops[2] not in consts or consts[ops[2]] not in range(0x80, 0x100):
            continue
        # follow the chain of eors with const regs in the next 16 insns
        seq = [consts[ops[2]]]
        rots = []
        for j in range(i + 1, min(i + 20, n)):
            aj, mj, oj = insns[j]
            pj = [x.strip() for x in oj.split(",")]
            if mj == "ubfx" and len(pj) == 4:
                rots.append(8 - arm.imm_of(pj[2]))
            if mj == "eor" and len(pj) == 3 and pj[2] in consts:
                seq.append(consts[pj[2]])
            if len(seq) == 4 and len(rots) >= 4:
                break
        if len(seq) == 4:
            key = (tuple(seq), tuple(rots[:4]))
            shapes[key] += 1
            sites.setdefault(key, a)
    if not shapes:
        raise RuntimeError("V1 encoder loop not found")
    (seq, rots), cnt = shapes.most_common(1)[0]
    return dict(init=hex(seq[0]), k1=hex(seq[1]), k2=hex(seq[2]), k3=hex(seq[3]), rot=list(rots),
                sites=cnt, first_site=hex(sites[(seq, rots)]))


def _const_values(insns):
    """{addr_of_last_mov: (reg, value)} for every 64-bit mov/movk chain state."""
    import arm
    out = []
    cur = {}
    for idx, (a, m, o) in enumerate(insns):
        ops = [x.strip() for x in o.split(",")]
        if m in ("mov", "movz", "movn") and len(ops) == 2 and ops[1].startswith("#") and ops[0][:1] in "xw":
            w = 64 if ops[0][0] == "x" else 32
            cur[ops[0][1:]] = arm.imm_of(ops[1]) & ((1 << w) - 1)
            out.append((idx, ops[0][1:], cur[ops[0][1:]]))
        elif m == "movk" and ops and ops[0][1:] in cur:
            sh = int(ops[2].split("#")[1], 0) if len(ops) > 2 else 0
            r = ops[0][1:]
            cur[r] = (cur[r] & ~(0xFFFF << sh)) | ((arm.imm_of(ops[1]) & 0xFFFF) << sh)
            out.append((idx, r, cur[r]))
        elif ops and ops[0][:1] in "xw" and ops[0][1:] in cur and m not in ("str", "stp", "stur", "strb", "strh", "cmp", "cmn", "tst", "cbz", "cbnz", "tbz", "tbnz"):
            del cur[ops[0][1:]]
    return out


def locate_u64(insns):
    """u64 obfuscation: 64-bit const K, then `eor xA, xB, xK; ror xD, xA, #r` -> (K, r)."""
    from collections import Counter
    import arm
    c = Counter()
    for idx, r, v in _const_values(insns):
        if v < (1 << 48):
            continue
        for j in range(idx + 1, min(idx + 4, len(insns))):
            a, m, o = insns[j]
            ops = [x.strip() for x in o.split(",")]
            if m == "eor" and len(ops) == 3 and ("x" + r) in ops[1:]:
                k = j + 1
                if k < len(insns) and insns[k][1] == "ror":
                    p = [x.strip() for x in insns[k][2].split(",")]
                    if len(p) == 3 and p[1] == ops[0] and p[2].startswith("#"):
                        c[(v, arm.imm_of(p[2]))] += 1
                break
    if not c:
        raise RuntimeError("u64 obfuscation constant not found")
    (mask, rot), n = c.most_common(1)[0]
    return dict(mask=hex(mask), ror=rot, sites=n)


def locate_fnv(insns):
    """FNV-1a 64: a loop `eor h, h, byte; mul h, h, prime` with prime 0x100000001b3 in a register;
    the basis is the other 64-bit constant loaded into h before the loop."""
    from collections import Counter
    vals = _const_values(insns)
    c = Counter()
    byidx = {}
    for idx, r, v in vals:
        byidx.setdefault(idx, []).append((r, v))
    prime_regs = [(idx, r) for idx, r, v in vals if v == FNV_PRIME]
    for pidx, preg in prime_regs:
        # find `mul xH, xT, x<preg>` within 24 insns, then the eor before it gives h
        for j in range(pidx + 1, min(pidx + 24, len(insns))):
            a, m, o = insns[j]
            ops = [x.strip() for x in o.split(",")]
            if m == "mul" and len(ops) == 3 and ops[2] == "x" + preg:
                # basis: last 64-bit const written to the eor source register before the loop
                for k in range(j - 1, max(0, pidx - 24), -1):
                    a2, m2, o2 = insns[k]
                    p2 = [x.strip() for x in o2.split(",")]
                    if m2 == "eor" and len(p2) == 3 and p2[0] == ops[1]:
                        src = p2[1]
                        for idx2, r2, v2 in reversed([x for x in vals if pidx - 24 <= x[0] < k]):
                            if "x" + r2 == src and v2 >= (1 << 48):
                                c[v2] += 1
                                break
                        break
                break
    if not c:
        raise RuntimeError("FNV basis not found")
    basis, n = c.most_common(1)[0]
    return dict(basis=hex(basis), prime=hex(FNV_PRIME), sites=n)


def locate_all(mo, insns=None, rng=None):
    from arm import Disasm
    if rng is None:
        rng = _warden_range(mo)
    if insns is None:
        insns = Disasm(mo).range(*rng)
    out = locate_aes(mo, *rng)
    out["v1"] = locate_v1(insns)
    out["u64"] = locate_u64(insns)
    out["fnv"] = locate_fnv(insns)
    return out


def params_from_args(args):
    """Shared CLI helper: --build JSON (preferred) and/or --framework binary."""
    build = getattr(args, "build", None)
    fw = getattr(args, "framework", None)
    if build:
        return Params.from_build(build, fw)
    if fw:
        return Params.from_framework(fw)
    raise SystemExit("need --build data/build/<tag>.json or --framework path/to/UnityFramework")
