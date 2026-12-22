"""arm64 helpers: capstone wrapper plus fast bit-level decoders for the handful of
instruction forms the tools scan for (BL/B, ADRP/ADD, LDR/STR imm, MOV/MOVK chains)."""
import hashlib
import struct

try:
    import capstone
except ImportError:  # pragma: no cover
    capstone = None

M64 = 0xFFFFFFFFFFFFFFFF


def sx(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


def word(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


# ---- raw decoders (return None when the word is not of that form) ----
def bl_target(w, pc):
    if (w & 0xFC000000) == 0x94000000:
        return pc + 4 * sx(w & 0x3FFFFFF, 26)
    return None


def b_target(w, pc):
    if (w & 0xFC000000) == 0x14000000:
        return pc + 4 * sx(w & 0x3FFFFFF, 26)
    return None


def bcond_target(w, pc):
    if (w & 0xFF000010) == 0x54000000 or (w & 0x7E000000) == 0x34000000:  # b.cond, cbz/cbnz
        return pc + 4 * sx((w >> 5) & 0x7FFFF, 19)
    if (w & 0x7E000000) == 0x36000000:  # tbz/tbnz
        return pc + 4 * sx((w >> 5) & 0x3FFF, 14)
    return None


def adrp(w, pc):
    """-> (rd, page) or None"""
    if (w & 0x9F000000) == 0x90000000:
        imm = ((w >> 29) & 3) | (((w >> 5) & 0x7FFFF) << 2)
        return w & 31, (pc & ~0xFFF) + (sx(imm, 21) << 12)
    return None


def adr(w, pc):
    if (w & 0x9F000000) == 0x10000000:
        imm = ((w >> 29) & 3) | (((w >> 5) & 0x7FFFF) << 2)
        return w & 31, pc + sx(imm, 21)
    return None


def add_imm(w):
    """ADD Xd, Xn, #imm{,lsl 12} -> (rd, rn, imm) or None"""
    if (w & 0xFF800000) == 0x91000000:
        imm = (w >> 10) & 0xFFF
        if w & (1 << 22):
            imm <<= 12
        return w & 31, (w >> 5) & 31, imm
    return None


def ldst_uimm(w):
    """LDR/STR (unsigned immediate, GPR or SIMD) -> (rt, rn, byte offset, is_load, size) or None"""
    if (w & 0x3B000000) != 0x39000000:
        return None
    size = w >> 30
    v = (w >> 26) & 1
    opc = (w >> 22) & 3
    if v and (opc & 2):
        scale = 4  # 128-bit q
    else:
        scale = size
    imm = ((w >> 10) & 0xFFF) << scale
    if v:
        is_load = bool(opc & 1)
    else:
        is_load = opc != 0  # 01 ldr, 10/11 ldrs*
    return w & 31, (w >> 5) & 31, imm, is_load, 1 << scale


def is_svc0(w):
    return w == 0xD4000001


def is_ret(w):
    return (w & 0xFFFFFC1F) == 0xD65F0000


def is_brk(w):
    return (w & 0xFFE0001F) == 0xD4200000


def is_prologue(w):
    """stp x?,x?,[sp,#-N]! (pre-index, 64-bit) or sub sp,sp,#N"""
    return (w & 0xFFC003E0) == 0xA98003E0 or (w & 0xFF8003FF) == 0xD10003FF


def mask_word(w):
    """Zero relocation-/layout-dependent immediates: branch targets, ADR/ADRP,
    LDR literal, ADD/LDR/STR imm12 (page offsets)."""
    if (w & 0x7C000000) == 0x14000000:  # b / bl
        return w & 0xFC000000
    if (w & 0xFF000010) == 0x54000000:  # b.cond
        return w & 0xFF00001F
    if (w & 0x7E000000) == 0x34000000:  # cbz/cbnz
        return w & 0xFF00001F
    if (w & 0x7E000000) == 0x36000000:  # tbz/tbnz
        return w & 0xFFF8001F
    if (w & 0x1F000000) == 0x10000000:  # adr/adrp
        return w & 0x9F00001F
    if (w & 0x3B000000) == 0x18000000:  # ldr literal
        return w & 0xFF00001F
    if (w & 0xFF800000) == 0x91000000:  # add imm (64)
        return w & 0xFFC003FF
    return w


def masked_hash(buf):
    """sha1 of the masked instruction stream (first 16 hex chars)."""
    n = len(buf) // 4
    ws = struct.unpack_from("<%dI" % n, buf, 0)
    return hashlib.sha1(struct.pack("<%dI" % n, *[mask_word(w) for w in ws])).hexdigest()[:16]


class Disasm(object):
    """Lazy capstone disassembly over a Mach-O (common.macho.MachO)."""

    def __init__(self, mo):
        if capstone is None:
            raise RuntimeError("capstone is required: python3 -m pip install -r requirements.txt")
        self.mo = mo
        self.md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        self.md.detail = False
        self._cache = {}

    def one(self, a):
        r = self._cache.get(a)
        if r is None:
            l = list(self.md.disasm_lite(self.mo.read(a, 4), a))
            r = (l[0][2], l[0][3]) if l else ("?", "")
            self._cache[a] = r
        return r

    def range(self, lo, hi):
        """[(addr, mnemonic, op_str)] over [lo,hi); undecodable words become ('?','')."""
        buf = self.mo.read(lo, hi - lo)
        out = []
        a = lo
        while a < hi:
            got = False
            for (addr, size, mn, ops) in self.md.disasm_lite(buf[a - lo:], a):
                out.append((addr, mn, ops))
                a = addr + size
                got = True
            if a < hi:
                out.append((a, "?", ""))
                a += 4
            if not got and a >= hi:
                break
        return out

    def text(self, a, n=20):
        return ["%#x  %s %s" % (x, m, o) for x, m, o in self.range(a, a + 4 * n)]


def imm_of(op):
    """parse '#0x1f' / '#-5' -> int"""
    op = op.strip()
    if op.startswith("#"):
        op = op[1:]
    return int(op, 0)



def main():
    import argparse
    import os
    import sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from macho import MachO
    ap = argparse.ArgumentParser(description="Disassemble a UnityFramework range offline (capstone).")
    ap.add_argument("--framework", required=True)
    ap.add_argument("addr", help="VA (hex) or exported symbol name")
    ap.add_argument("count", nargs="?", type=int, default=20)
    a = ap.parse_args()
    mo = MachO(a.framework)
    va = mo.symbols[a.addr] if a.addr in mo.symbols else int(a.addr, 16)
    stubs = mo.stubs
    for line in Disasm(mo).text(va, a.count):
        t = line.split("#0x")[-1] if "bl #0x" in line or "b #0x" in line else None
        if t:
            try:
                n = stubs.get(int(t, 16))
                if n:
                    line += "    ; " + n
            except ValueError:
                pass
        print(line)


if __name__ == "__main__":
    main()
