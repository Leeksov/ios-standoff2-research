"""Small Unicorn machine over a Mach-O image, for offline slices of Warden code
(string decoders, SVC number recovery, job-local decryption loops). Not a process
emulator: see tools/emu/ for the full chomper bench.

- the whole image is mapped at its VAs with chained-fixup rebases applied;
  bound pointers (GOT) point at a trap page so calls through them are caught;
- calls into __TEXT,__stubs are modelled for malloc/calloc/realloc/free/memcpy/memmove/
  memset/bzero/strlen/memcmp/bcmp; every other import returns 0;
- a bump heap and a stack are mapped above the image.
"""
import struct

from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED, UC_HOOK_INTR
from unicorn.arm64_const import (UC_ARM64_REG_X0, UC_ARM64_REG_X29, UC_ARM64_REG_X30,
                                 UC_ARM64_REG_SP, UC_ARM64_REG_PC, UC_ARM64_REG_LR)

PAGE = 0x1000


def X(n):
    if n <= 28:
        return UC_ARM64_REG_X0 + n
    return {29: UC_ARM64_REG_X29, 30: UC_ARM64_REG_X30}[n]


class Mini(object):
    STACK = 0x7F0000000
    STACK_SIZE = 0x200000
    HEAP = 0x7E0000000
    HEAP_SIZE = 0x1000000
    TRAP = 0x7D0000000

    def __init__(self, mo, fixups=True):
        self.mo = mo
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        top = 0
        for s in mo.segments:
            if s.name == "__PAGEZERO":
                continue
            top = max(top, s.vmaddr + s.vmsize)
        self.image_end = (top + PAGE - 1) & ~(PAGE - 1)
        self.uc.mem_map(0, self.image_end)
        for s in mo.segments:
            if s.name in ("__PAGEZERO", "__LINKEDIT") or not s.filesize:
                continue
            data = mo.raw[mo.base + s.fileoff:mo.base + s.fileoff + s.filesize]
            if fixups and s.name != "__TEXT":
                data = bytearray(data)
                for va, f in mo.fixups.items():
                    if s.vmaddr <= va < s.vmaddr + s.filesize:
                        v = f[1] & 0xFFFFFFFFFFFFFF if f[0] == "rebase" else self.TRAP
                        struct.pack_into("<Q", data, va - s.vmaddr, v)
                data = bytes(data)
            self.uc.mem_write(s.vmaddr, bytes(data))
        self.uc.mem_map(self.STACK, self.STACK_SIZE)
        self.uc.mem_map(self.HEAP, self.HEAP_SIZE)
        self.uc.mem_map(self.TRAP, PAGE)
        self.uc.mem_write(self.TRAP, b"\xc0\x03\x5f\xd6" * (PAGE // 4))  # ret
        st = mo.sect("__TEXT", "__stubs")
        self.stub_lo, self.stub_hi = (st.addr, st.end) if st else (0, 0)
        self.stubs = mo.stubs
        self.models = {}
        for name in ("_malloc", "_calloc", "_realloc", "_free", "_memcpy", "_memmove", "_memset", "_bzero",
                     "_strlen", "_memcmp", "_bcmp", "___bzero"):
            a = mo.stub_by_name(name)
            if a is not None:
                self.models[a] = name
        self.calls = []
        self.mallocs = []
        self.hp = 0
        self.overrides = {}   # import name -> fn(mini) -> return value | Mini.STOP | None (fall through)
        self.svc = None       # fn(mini, number) -> x0, called on `svc #0`
        self.uc.hook_add(UC_HOOK_INTR, self._intr)
        self.uc.hook_add(UC_HOOK_CODE, self._stub_hook, begin=self.stub_lo, end=max(self.stub_lo, self.stub_hi - 1))
        self.uc.hook_add(UC_HOOK_CODE, self._trap_hook, begin=self.TRAP, end=self.TRAP + PAGE - 1)
        self.uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._unmapped)

    # ---- helpers ----
    def reg(self, n):
        return self.uc.reg_read(X(n))

    def set(self, n, v):
        self.uc.reg_write(X(n), v & 0xFFFFFFFFFFFFFFFF)

    def read(self, a, n):
        return bytes(self.uc.mem_read(a, n))

    def write(self, a, b):
        self.uc.mem_write(a, bytes(b))

    def u64(self, a):
        return struct.unpack("<Q", self.read(a, 8))[0]

    def alloc(self, n):
        if n > 0x100000:  # garbage size from a half-initialised slice
            return 0
        n = max(1, n)
        if self.hp + n + 0x20 > self.HEAP_SIZE:
            self.hp = 0  # wrap: the slices we run are short-lived
        a = self.HEAP + self.hp
        self.hp += (n + 0x1F) & ~0xF
        self.uc.mem_write(a, b"\0" * n)
        self.mallocs.append((a, n))
        return a

    def reset(self, sp_off=0x100000):
        for r in range(29):
            self.set(r, 0)
        self.set(29, self.STACK + sp_off + 0x10000)
        self.set(30, 0)
        self.uc.reg_write(UC_ARM64_REG_SP, self.STACK + sp_off)
        self.calls = []
        self.mallocs = []
        self.hp = 0

    def _ret(self, v=None):
        if v is not None:
            self.set(0, v)
        self.uc.reg_write(UC_ARM64_REG_PC, self.uc.reg_read(UC_ARM64_REG_LR))

    STOP = object()

    def _intr(self, uc, intno, ud):
        n = self.reg(16) & 0xFFFFFFFF
        self.calls.append((self.pc(), "svc:%d" % n))
        if self.svc is None:
            uc.emu_stop()
            return
        self.set(0, self.svc(self, n) or 0)

    def _stub_hook(self, uc, a, size, ud):
        name = self.models.get(a) or self.stubs.get(a, hex(a))
        x0, x1, x2 = self.reg(0), self.reg(1), self.reg(2)
        self.calls.append((a, name))
        ov = self.overrides.get(name)
        if ov is not None:
            r = ov(self)
            if r is self.STOP:
                uc.emu_stop()
                return
            if r is not None:
                return self._ret(r)
        try:
            if name == "_malloc":
                return self._ret(self.alloc(x0))
            if name == "_calloc":
                return self._ret(self.alloc(x0 * x1))
            if name == "_realloc":
                b = self.alloc(x1)
                if x0:
                    old = [n for p, n in self.mallocs if p == x0]
                    if old:
                        self.write(b, self.read(x0, min(old[0], x1)))
                return self._ret(b)
            if name in ("_memcpy", "_memmove"):
                if x2 and x2 < 0x1000000:
                    self.write(x0, self.read(x1, x2))
                return self._ret(x0)
            if name == "_memset":
                if x2 < 0x1000000:
                    self.write(x0, bytes([x1 & 0xFF]) * x2)
                return self._ret(x0)
            if name in ("_bzero", "___bzero"):
                if x1 < 0x1000000:
                    self.write(x0, b"\0" * x1)
                return self._ret(0)
            if name == "_strlen":
                n = 0
                while self.read(x0 + n, 1) != b"\0" and n < 0x10000:
                    n += 1
                return self._ret(n)
            if name in ("_memcmp", "_bcmp"):
                a_, b_ = self.read(x0, x2), self.read(x1, x2)
                return self._ret(0 if a_ == b_ else 1)
        except UcError:
            pass
        return self._ret(0)

    def _trap_hook(self, uc, a, size, ud):
        self.calls.append((a, "got-call"))
        self._ret(0)

    def _unmapped(self, uc, access, a, size, value, ud):
        try:
            uc.mem_map(a & ~(PAGE - 1), PAGE)
            return True
        except UcError:
            return False

    def run(self, start, until=None, count=20000):
        """Run from start; stop at `until` (address) or after `count` instructions.
        Returns True when `until` was reached."""
        try:
            self.uc.emu_start(start, until if until is not None else 0xFFFFFFFFFFFF, count=count)
        except UcError:
            return False
        return until is not None and self.uc.reg_read(UC_ARM64_REG_PC) == until

    def pc(self):
        return self.uc.reg_read(UC_ARM64_REG_PC)
