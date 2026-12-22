"""Minimal Mach-O 64 (arm64) reader: segments, sections, symtab, stubs, chained fixups,
function starts from __unwind_info. Pure Python, no third-party deps.

All addresses are VAs. For UnityFramework the file offset equals the VA (image base 0),
but this reader always translates through the segment table.
"""
import mmap
import os
import struct

LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_UUID = 0x1B
LC_ID_DYLIB = 0xD
LC_LOAD_DYLIB = 0xC
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_FUNCTION_STARTS = 0x26
LC_ENCRYPTION_INFO_64 = 0x2C
LC_BUILD_VERSION = 0x32

FAT_MAGIC = 0xCAFEBABE
MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C


class Section(object):
    __slots__ = ("segname", "sectname", "addr", "size", "offset", "flags", "reserved1", "reserved2")

    def __init__(self, segname, sectname, addr, size, offset, flags, r1, r2):
        self.segname, self.sectname = segname, sectname
        self.addr, self.size, self.offset, self.flags = addr, size, offset, flags
        self.reserved1, self.reserved2 = r1, r2

    @property
    def end(self):
        return self.addr + self.size

    def __repr__(self):
        return "<Section %s,%s %#x+%#x>" % (self.segname, self.sectname, self.addr, self.size)


class Segment(object):
    __slots__ = ("name", "vmaddr", "vmsize", "fileoff", "filesize", "maxprot", "initprot", "sections")

    def __init__(self, name, vmaddr, vmsize, fileoff, filesize, maxprot, initprot):
        self.name, self.vmaddr, self.vmsize = name, vmaddr, vmsize
        self.fileoff, self.filesize, self.maxprot, self.initprot = fileoff, filesize, maxprot, initprot
        self.sections = []

    def __repr__(self):
        return "<Segment %s %#x+%#x>" % (self.name, self.vmaddr, self.vmsize)


def _cstr(b):
    return b.split(b"\0", 1)[0].decode("latin1")


def thin_arm64(data):
    """Return (offset, size) of the arm64 slice of a (possibly fat) Mach-O buffer."""
    magic = struct.unpack_from(">I", data, 0)[0]
    if magic == FAT_MAGIC:
        n = struct.unpack_from(">I", data, 4)[0]
        for i in range(n):
            cpu, sub, off, size, align = struct.unpack_from(">iiIII", data, 8 + 20 * i)
            if cpu == CPU_TYPE_ARM64:
                return off, size
        raise ValueError("no arm64 slice")
    return 0, len(data)


def is_macho(path):
    try:
        with open(path, "rb") as f:
            h = f.read(4)
    except (IOError, OSError):
        return False
    return h in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")


class MachO(object):
    def __init__(self, path):
        self.path = path
        f = open(path, "rb")
        self._f = f
        self.raw = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        self.base, size = thin_arm64(self.raw)
        self.size = size
        magic, cpu, sub, ftype, ncmds, sizeofcmds, flags, _ = struct.unpack_from("<IiiIIIII", self.raw, self.base)
        if magic != MH_MAGIC_64:
            raise ValueError("%s: not a 64-bit Mach-O" % path)
        self.cputype, self.filetype, self.flags = cpu, ftype, flags
        self.segments = []
        self.sections = []
        self.dylibs = []
        self.id_dylib = None
        self.uuid = None
        self.cryptid = None
        self.symtab = None
        self.dysymtab = None
        self.chained = None
        self.fstarts_cmd = None
        self.min_os = None
        off = self.base + 32
        for _ in range(ncmds):
            cmd, cs = struct.unpack_from("<II", self.raw, off)
            if cmd == LC_SEGMENT_64:
                name = _cstr(self.raw[off + 8:off + 24])
                vmaddr, vmsize, fileoff, filesize, maxp, initp, nsects, _fl = struct.unpack_from("<QQQQiiII", self.raw, off + 24)
                seg = Segment(name, vmaddr, vmsize, fileoff, filesize, maxp, initp)
                for j in range(nsects):
                    s = off + 72 + 80 * j
                    sect = _cstr(self.raw[s:s + 16])
                    segn = _cstr(self.raw[s + 16:s + 32])
                    addr, ssize, soff, _a, _ro, _nr, sfl, r1, r2, _r3 = struct.unpack_from("<QQIIIIIIII", self.raw, s + 32)
                    sec = Section(segn, sect, addr, ssize, soff, sfl, r1, r2)
                    seg.sections.append(sec)
                    self.sections.append(sec)
                self.segments.append(seg)
            elif cmd == LC_SYMTAB:
                self.symtab = struct.unpack_from("<IIII", self.raw, off + 8)
            elif cmd == LC_DYSYMTAB:
                self.dysymtab = struct.unpack_from("<18I", self.raw, off + 8)
            elif cmd == LC_UUID:
                self.uuid = self.raw[off + 8:off + 24].hex()
            elif cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_ID_DYLIB):
                noff = struct.unpack_from("<I", self.raw, off + 8)[0]
                name = _cstr(self.raw[off + noff:off + cs])
                if cmd == LC_ID_DYLIB:
                    self.id_dylib = name
                else:
                    self.dylibs.append(name)
            elif cmd == LC_DYLD_CHAINED_FIXUPS:
                self.chained = struct.unpack_from("<II", self.raw, off + 8)
            elif cmd == LC_FUNCTION_STARTS:
                self.fstarts_cmd = struct.unpack_from("<II", self.raw, off + 8)
            elif cmd == LC_ENCRYPTION_INFO_64:
                self.cryptid = struct.unpack_from("<III", self.raw, off + 8)[2]
            elif cmd == LC_BUILD_VERSION:
                plat, minos = struct.unpack_from("<II", self.raw, off + 8)
                self.min_os = "%d.%d" % (minos >> 16, (minos >> 8) & 0xFF)
            off += cs
        self._syms = None
        self._fixups = None
        self._stubs = None

    # ---- address translation ----
    def seg(self, name):
        for s in self.segments:
            if s.name == name:
                return s
        return None

    def sect(self, segname, sectname):
        for s in self.sections:
            if s.segname == segname and s.sectname == sectname:
                return s
        return None

    def sect_at(self, va):
        for s in self.sections:
            if s.addr <= va < s.addr + s.size:
                return s
        return None

    def va2off(self, va):
        for s in self.segments:
            if s.vmaddr <= va < s.vmaddr + s.filesize:
                return self.base + s.fileoff + (va - s.vmaddr)
        raise KeyError("VA %#x not file-backed" % va)

    def read(self, va, n):
        o = self.va2off(va)
        return bytes(self.raw[o:o + n])

    def u32(self, va):
        return struct.unpack_from("<I", self.raw, self.va2off(va))[0]

    def u64(self, va):
        return struct.unpack_from("<Q", self.raw, self.va2off(va))[0]

    def cstring(self, va, maxlen=4096):
        b = self.read(va, maxlen)
        return b.split(b"\0", 1)[0]

    def text_bytes(self, lo, hi):
        """bytes of [lo,hi) (must be in one segment)."""
        return self.read(lo, hi - lo)

    # ---- symbols ----
    @property
    def symbols(self):
        """dict name -> VA for defined (N_SECT) symbols."""
        if self._syms is None:
            self._syms = {}
            if self.symtab:
                symoff, nsyms, stroff, strsize = self.symtab
                so = self.base + symoff
                st = self.base + stroff
                raw = self.raw
                for i in range(nsyms):
                    strx, ntype, nsect, ndesc, nvalue = struct.unpack_from("<IBBHQ", raw, so + 16 * i)
                    if ntype & 0xE0:  # stab
                        continue
                    if (ntype & 0x0E) == 0x0E:  # N_SECT
                        e = raw.find(b"\0", st + strx)
                        self._syms[raw[st + strx:e].decode("latin1")] = nvalue
        return self._syms

    def _symname(self, idx):
        symoff, nsyms, stroff, strsize = self.symtab
        strx = struct.unpack_from("<I", self.raw, self.base + symoff + 16 * idx)[0]
        st = self.base + stroff + strx
        e = self.raw.find(b"\0", st)
        return self.raw[st:e].decode("latin1")

    @property
    def stubs(self):
        """dict stub VA -> imported symbol name (from __TEXT,__stubs + indirect symtab)."""
        if self._stubs is None:
            self._stubs = {}
            sec = self.sect("__TEXT", "__stubs")
            if sec and self.dysymtab:
                indirectsymoff, nind = self.dysymtab[12], self.dysymtab[13]
                esz = sec.reserved2 or 12
                for k in range(sec.size // esz):
                    i = sec.reserved1 + k
                    if i >= nind:
                        break
                    si = struct.unpack_from("<I", self.raw, self.base + indirectsymoff + 4 * i)[0]
                    if si & 0xC0000000:
                        continue
                    self._stubs[sec.addr + k * esz] = self._symname(si)
        return self._stubs

    def stub_by_name(self, name):
        for a, n in self.stubs.items():
            if n == name:
                return a
        return None

    # ---- chained fixups ----
    def imports(self):
        if not self.chained:
            return []
        doff = self.base + self.chained[0]
        ver, starts_off, imp_off, sym_off, imp_cnt, imp_fmt, sym_fmt = struct.unpack_from("<7I", self.raw, doff)
        out = []
        for i in range(imp_cnt):
            if imp_fmt == 1:  # DYLD_CHAINED_IMPORT: lib_ordinal:8 weak:1 name_offset:23
                noff = struct.unpack_from("<I", self.raw, doff + imp_off + 4 * i)[0] >> 9
            elif imp_fmt == 2:  # ..._ADDEND
                noff = struct.unpack_from("<I", self.raw, doff + imp_off + 8 * i)[0] >> 9
            else:  # ..._ADDEND64: lib_ordinal:16 weak:1 reserved:15 name_offset:32
                noff = struct.unpack_from("<Q", self.raw, doff + imp_off + 16 * i)[0] >> 32
            s = doff + sym_off + noff
            e = self.raw.find(b"\0", s)
            out.append(self.raw[s:e].decode("latin1"))
        return out

    @property
    def fixups(self):
        """dict location VA -> ('rebase', target_va) | ('bind', name, addend).
        Supports DYLD_CHAINED_PTR_64 (2) and DYLD_CHAINED_PTR_64_OFFSET (6)."""
        if self._fixups is not None:
            return self._fixups
        fx = {}
        self._fixups = fx
        if not self.chained:
            return fx
        names = self.imports()
        doff = self.base + self.chained[0]
        ver, starts_off, imp_off, sym_off, imp_cnt, imp_fmt, sym_fmt = struct.unpack_from("<7I", self.raw, doff)
        si = doff + starts_off
        seg_count = struct.unpack_from("<I", self.raw, si)[0]
        seg_offs = struct.unpack_from("<%dI" % seg_count, self.raw, si + 4)
        raw = self.raw
        text = self.seg("__TEXT")
        image_base = text.vmaddr if text else 0
        for segi, so in enumerate(seg_offs):
            if not so:
                continue
            p = si + so
            ssize, page_size, fmt, seg_offset, maxptr, page_count = struct.unpack_from("<IHHQIH", raw, p)
            starts = struct.unpack_from("<%dH" % page_count, raw, p + 22)
            seg = self.segments[segi]
            for pi, st in enumerate(starts):
                if st == 0xFFFF:
                    continue
                loc = seg.fileoff + pi * page_size + st
                while True:
                    v = struct.unpack_from("<Q", raw, self.base + loc)[0]
                    va = seg.vmaddr + (loc - seg.fileoff)
                    bind = v >> 63
                    nxt = (v >> 51) & 0xFFF
                    if bind:
                        ordi = v & 0xFFFFFF
                        add = (v >> 24) & 0xFF
                        fx[va] = ("bind", names[ordi] if ordi < len(names) else "#%d" % ordi, add)
                    else:
                        tgt = v & 0xFFFFFFFFF
                        high8 = (v >> 36) & 0xFF
                        if fmt == 6:
                            tgt = image_base + tgt
                        fx[va] = ("rebase", tgt | (high8 << 56))
                    if not nxt:
                        break
                    loc += nxt * 4
        return fx

    def ptr(self, va):
        """Pointer value at VA with chained fixups applied (rebase -> target VA, bind -> None)."""
        f = self.fixups.get(va)
        if f is None:
            return self.u64(va)
        return f[1] if f[0] == "rebase" else None

    def got_names(self):
        """dict GOT slot VA -> bound symbol name, for __got / __auth_got."""
        out = {}
        for sec in self.sections:
            if sec.sectname in ("__got", "__auth_got", "__la_symbol_ptr"):
                for a in range(sec.addr, sec.addr + sec.size, 8):
                    f = self.fixups.get(a)
                    if f and f[0] == "bind":
                        out[a] = f[1]
        return out

    # ---- function starts ----
    def unwind_entries(self):
        """[(function start VA, compact-unwind encoding)] from __TEXT,__unwind_info, sorted.
        NB: ld64 folds consecutive functions with identical encodings into one entry, so a
        run of code without unwind info (encoding 0) shows up as a single entry."""
        sec = self.sect("__TEXT", "__unwind_info")
        if not sec:
            return []
        b = self.base + sec.offset
        raw = self.raw
        ver, ceo, cec, peo, pec, ixo, ixc = struct.unpack_from("<7I", raw, b)
        common = struct.unpack_from("<%dI" % cec, raw, b + ceo) if cec else ()
        text = self.seg("__TEXT")
        ib = text.vmaddr if text else 0
        out = {}
        for i in range(ixc):
            fo, slo, lsda = struct.unpack_from("<III", raw, b + ixo + 12 * i)
            if not slo:
                continue
            p = b + slo
            kind = struct.unpack_from("<I", raw, p)[0]
            if kind == 2:
                eoff, ecnt = struct.unpack_from("<HH", raw, p + 4)
                for k in range(ecnt):
                    f, enc = struct.unpack_from("<II", raw, p + eoff + 8 * k)
                    out[ib + f] = enc
            elif kind == 3:
                eoff, ecnt, encoff, enccnt = struct.unpack_from("<HHHH", raw, p + 4)
                local = struct.unpack_from("<%dI" % enccnt, raw, p + encoff) if enccnt else ()
                for k in range(ecnt):
                    e = struct.unpack_from("<I", raw, p + eoff + 4 * k)[0]
                    ei = e >> 24
                    enc = common[ei] if ei < cec else local[ei - cec]
                    out[ib + fo + (e & 0xFFFFFF)] = enc
        return sorted(out.items())

    def unwind_starts(self):
        return [a for a, _ in self.unwind_entries()]

    def no_unwind_run(self, va):
        """[lo, hi) of the encoding-0 (no unwind info) run that contains VA, or None."""
        ents = self.unwind_entries()
        import bisect
        starts = [a for a, _ in ents]
        i = bisect.bisect_right(starts, va) - 1
        if i < 0 or ents[i][1] != 0:
            return None
        hi = starts[i + 1] if i + 1 < len(starts) else self.sect("__TEXT", "__text").end
        return starts[i], hi

    def function_starts(self):
        """LC_FUNCTION_STARTS if present, else unwind starts."""
        if self.fstarts_cmd:
            off, size = self.fstarts_cmd
            data = self.raw[self.base + off:self.base + off + size]
            text = self.seg("__TEXT")
            addr = text.vmaddr if text else 0
            out = []
            i = 0
            while i < len(data):
                v = 0
                sh = 0
                while True:
                    c = data[i]
                    i += 1
                    v |= (c & 0x7F) << sh
                    sh += 7
                    if not c & 0x80:
                        break
                if v == 0:
                    break
                addr += v
                out.append(addr)
            return out
        return self.unwind_starts()

    def close(self):
        try:
            self.raw.close()
            self._f.close()
        except Exception:
            pass


def sha256_file(path):
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def basename(p):
    return os.path.basename(p.rstrip("/"))
