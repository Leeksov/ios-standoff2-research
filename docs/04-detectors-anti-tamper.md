# 04 — Detector jobs and anti-tamper

Jobs 7, 20, 21 and 24 (report fields D.J, D.F, D.G, D.E) and the anti-tamper machinery
that surrounds every large job. All addresses are `UnityFramework` VAs (image base 0).
Everything that detects tampering with Warden itself ends in a crash trap, never in the
report.
```mermaid
flowchart TB
    API["before each libc / mach API call"] --> PRO{"prologue = LDR/ADRP/MOVZ…+BR<br/>or BRK?"}
    PRO -->|yes| TRAP
    PRO -->|no| REB{"TASK_DYLD_INFO:<br/>sharedCacheBase &gt; API ptr?"}
    REB -->|yes| TRAP
    REB -->|no| DBG{"getppid ≠ 1 · P_TRACED ·<br/>task_threads fails · BCR.E set?"}
    DBG -->|yes| TRAP
    DBG -->|no| CALL["call API, continue job"]
    TRAP["trap block (90 sites)<br/>getppid → sleep 1 s → rng<br/>x30 = *(0x94394e0) = 0<br/>clobber regs · sub sp, rnd"] --> BR["br x30 → PC 0<br/>(thread crash)"]
    BR -.-> DEC["mov x16,#41; svc; udf<br/>decoy, never reached"]
```

```mermaid
flowchart LR
    I["i = 0"] --> H{"_dyld_get_image_header(i)"}
    H -->|NULL| END["A = &quot;&quot;, B.A = i, B.B = _dyld_image_count()"]
    H -->|hdr| S["getsectiondata(hdr, __TEXT, __cstring)"]
    S --> M{"needle in section?<br/>20: com.saurik.substrated<br/>21: re.frida.Gadget<br/>7: com.test.h5gg"}
    M -->|yes| HIT["A = image path, B.A = i + 1"]
    M -->|no| N["i += 1"] --> H
```

## 0. Summary

| job | fn | size | report field | what it does |
|---|---|---|---|---|
| 20 | 0x2be3800 | 0x2b1c | **D.F** (tag 5) | `__TEXT,__cstring` of every dyld image is searched for `com.saurik.substrated` |
| 21 | 0x2be631c | 0x29c4 | **D.G** (tag 6) | same, needle `re.frida.Gadget` |
| 7  | 0x2be8ce0 | 0x29b0 | **D.J** (tag 7) | same, needle `com.test.h5gg` |
| 24 | 0x2bc510c | 0x1e6f4 | **D.E** (tag 9) | image *path* blacklist (21 entries, case-insensitive substring) |

Emulation confirmed this mapping. Planting a needle or an image changes exactly the matching field; the decoded reports are in `run_*/fp_out.txt`. The CONTEXT line "D.E = job24; D.F/D.G/D.J = jobs 20/21/7" is correct.

Each of the four jobs also runs a fixed anti-debug and anti-hook preamble:
- prologue hook checks on every dyld or mach API it calls;
- a dyld shared-cache-base check;
- direct-SVC `getppid`, `getpid` and `sysctl(P_TRACED)`;
- a hardware-breakpoint scan with `thread_get_state(ARM_DEBUG_STATE64)`.

**Any positive result goes to a crash routine. Nothing is ever written to the report.** There is no fallback to a direct SVC, and there is no "ppid==100 backdoor".

## 1. Result layout (job message, sret x8)

Jobs 20/21/7 (tags 5/6/7):
```
+0x00 u8  tag
+0x01..+0x20  String A (Rust {ptr,cap,len}; stored unaligned via stur q0,[x10,#1] then q at +0x10)
              effective: +0x08 ptr, +0x10 cap, +0x18 len   (clean: ptr=1(dangling),0,0)
+0x20 u64 B.A = index+1 of the image that matched, or, if nothing matched, the number of images enumerated
+0x28 u64 B.B = _dyld_image_count()
```
Job 24 (tag 9), written at 0x2be226c:
```
+0x08 ptr / +0x10 cap / +0x18 len : String A
+0x20 B.A = N_BLACKLIST(21) * image_index   (index where the loop stopped: matching index (0-based), or total images if clean)
+0x28 B.B = N_BLACKLIST(21) * _dyld_image_count()
+0x30..+0x58 : 40 bytes copied from sp+0x270 (searcher state; not serialized in report)
```
How the counters read in practice:
- **68/68**: 68 images were enumerated and `_dyld_image_count()` returned 68.
- **1428/1428**: 21 × 68, so all (image, blacklist entry) pairs were checked.
- **105/1449** (my HookKit plant at index 5 of 69): job 24 found a match at index 5.
- **68/68** (my plant in UnityFramework, the last image): a 20/21/7 match at index 67.

A mismatch between B.A and B.B tells the server that a match happened and where. It also exposes a `_dyld_image_count` / enumeration discrepancy, which an image-hiding tweak would cause.

**A on detection** is the full path from `_dyld_get_image_name(idx)` in its original case, copied into a String. In the report it appears V1-encoded. Decoded examples:
- `D.F.A = /private/var/containers/Bundle/Application/<UUID>/Standoff2.app/Frameworks/UnityFramework.framework/UnityFramework` (needle planted into UF `__cstring`)
- `D.E.A = /Library/MobileSubstrate/DynamicLibraries/HookKit.dylib` (fake image planted)

## 2. Jobs 20 / 21 / 7: the `__cstring` scans

The three functions are clones (a mnemonic diff gives about 170 differing lines, all of them the needle compare and register allocation). Flow of job 20 (offsets for 21 and 7 are analogous):

1. 0x2be3840: hook check on `_dyld_get_image_header`, then the dyld shared-cache check (sec. 4b), then `getppid`/`getpid`/`sysctl` (sec. 5), then the HW breakpoint scan over all threads (sec. 5). Each check is preceded by its own prologue checks on `task_threads`, `thread_get_state` and `vm_deallocate`.
2. 0x2be3fec: `_dyld_get_image_header(0)`. Two strings are decrypted in place (6- and 9-byte XOR blobs). Emulation of the `getsectiondata` args at 0x8f639f0 shows they are `"__TEXT"` and `"__cstring"`.
3. Loop at 0x2be41f8 over `i = 0 .. while _dyld_get_image_header(i) != NULL`. The loop is driven by the header returning NULL, not by `_dyld_image_count`. Each iteration does:
   - a hook check on `getsectiondata`, then `getsectiondata(hdr_i, "__TEXT", "__cstring", &size)`;
   - a hook check on `_dyld_get_image_header`, then `hdr = _dyld_get_image_header(i+1)` (x24 = i+1);
   - if the section exists and `size > len`, a byte-by-byte unrolled compare of the needle at positions `0 .. size-len-1`. The last possible position is excluded (off by one), and a section of exactly `len` bytes is skipped.
4. Needles, recovered from the `cmp w10,#imm` chains and confirmed dynamically:
   - job 20: `com.saurik.substrated` (21 bytes, scan loop at 0x2be43c4, gate `size>0x14`)
   - job 21: `re.frida.Gadget` (15 bytes, loop at 0x2be6edc, gate `size>0xe`)
   - job 7: `com.test.h5gg` (13 bytes, loop at 0x2be98a4, gate `size>0xc`)

   This is a raw byte match with no NUL handling, so it also matches inside longer strings, for example `com.saurik.substrated.plist`.
5. No match (0x2be4588): hook check on `_dyld_image_count`, then the dyld check, then result `{tag, "", B.A=i_end, B.B=_dyld_image_count()}`.
6. Match (0x2be44d4), in this order:
   - hook check on `_dyld_get_image_name`;
   - the dyld check;
   - a **second** round of `getppid`/`getpid`/`sysctl` and the BCR scan;
   - `_dyld_get_image_name(i)`;
   - hook check on `strlen`, then `strlen`, then `String::from` (0x2d30654, 0x2b5d668);
   - hook check on `_dyld_image_count`;
   - result `{tag, path, i+1, count}`.
7. Emulator: 66 of 68 images have a `__cstring` (log line `substrate-scan` in the harness).

The harness acceleration for 21 and 7 is in `det_hooks.py::mk_scan`. Loop entries are 0x2be6edc (x9 = x27+7, not-found → 0x2be6d04, found → 0x2be6ef0) and 0x2be98a4 (x9 = x27+6, → 0x2be96cc / 0x2be98b8).

## 3. Job 24: the image-name blacklist (D.E)

- 0x2bc510c .. 0x2bd22f0 decrypts 21 XOR-obfuscated strings into a `Vec<String>`. The ~250 `bl 0x2b59a34` sites are Vec-grow cold paths, not 250 entries. I dumped the Vec at runtime: `job24_blacklist.json`.

  ```
  cyinject, libcycript, zzzzLiberty.dylib, SSLKillSwitch2.dylib, 0Shadow.dylib, Shadow.dylib,
  MobileSubstrate.dylib, libsubstrate.dylib, libsandy.dylib, libsparkapplist.dylib,
  SubstrateInserter.dylib, zzzzzzUnSub.dylib, ...!@#, /usr/lib/Cephei.framework/Cephei,
  substitute-loader.dylib, substitute-inserter.dylib, systemhook.dylib, Frida, FridaGadget,
  HookKit, ImGui.dylib
  ```
- Preamble at 0x2bd22f0 is the same as in sec. 2: dyld check, getppid/getpid/sysctl (SVCs 0x2bd2398/0x2bd23fc/0x2bd2460), BCR scan. A second round (0x2bd2b90/0x2bd2be4/0x2bd2c50) follows `_dyld_image_count()` at 0x2bd29ec. Both rounds ran in the clean emulation.
- Loop at 0x2bd3250 over `idx = 0 .. while (name = _dyld_get_image_name(idx)) != NULL`. Each name gets hook checks on `_dyld_get_image_name` and `strlen`. Then for each entry:
  - lowercase ASCII copies of the name and of the entry are made (SIMD +0xBF / <0x1A / OR 0x20);
  - `name_lc.contains(entry_lc)`:
    - len(entry) == 1 → byte loop;
    - len(name) == len(entry) → `memcmp` (0x2bd3674);
    - len(name) > len(entry) → two-way `StrSearcher` (0x2d355b4).

  The clean run gave 1428 inner iterations (68 × 21), 1398 StrSearcher calls and 7 memcmp calls.
- A match jumps to 0x2be1258, which copies the original-case path. 0x2be2248 handles a zero-length name. Both continue to 0x2be226c, which writes tag 9.
- After the loop, 0x2bd4348 decrypts the whole list again and drops it. This looks like a compiler artifact (`BLACKLIST().len()` for the ×21 multiplier); coverage shows no extra API use.
- It is a case-insensitive *substring* match on the whole path. `Frida` therefore matches any path containing `frida`, and `HookKit` matches `.../HookKit.dylib`. The entry `...!@#` looks like a canary or placeholder.

## 4. Anti-tamper (a): prologue / inline-hook check

The same inline code runs before each checked import, on the target read from the GOT. It is in 11 functions with 91 sites (list in ``data/maps/1.2.0-antitamper.json``). Let i0, i1, i2 be the first three instruction words of the target:

```
A = (i0 == 0x58000050 /*LDR X16,#8*/) || ((i0 & 0x9F00001F) == 0x90000010 /*ADRP X16*/)
if (A && i1 == 0xD61F0200 /*BR X16*/)                                   -> DETECT
// MOVZ/MOVK chain: scan forward from fn while (w & 0xDF800000) == 0xD2800000 (MOVZ Xd / MOVK Xd, 64-bit)
if (chain_len >= 1 && (next & 0xFFFFFC1F) == 0xD61F0000 /*BR Xn*/)     -> DETECT
if ((i0 & 0x9F000000) == 0x90000000 /*ADRP any*/) {
    w = ((i1 & 0xFF000000) == 0x91000000 /*ADD imm 64*/) ? i2 : i1;
    if ((w & 0xFFFFFC1F) == 0xD61F0000 /*BR any*/)                     -> DETECT
} else if (i0 == 0x58000050 && i1 == 0xD61F0200)                       -> DETECT
if ((i0 & 0xFFE0001F) == 0xD4200000 /*BRK #any*/)                      -> DETECT
```

The earlier public notes' "bare RET" pattern does **not** exist. The check does not catch any of the following:
- `B imm26` trampolines
- `LDR X17,#8; BR X17` or any non-x16 literal register
- `BLR`
- MOVN chains
- a hook placed further into the function
- `B`/`BR` after other instructions

Checked APIs per job (``data/maps/1.2.0-antitamper.json``):
- **jobs 20/21/7:** `_dyld_get_image_header`, `_task_threads` ×2, `_thread_get_state` ×2, `_vm_deallocate` ×4, `_getsectiondata`, `_dyld_get_image_name`, `_strlen`, `_dyld_image_count` ×2
- **job 24:** `_task_threads` ×2, `_thread_get_state` ×2, `_vm_deallocate` ×4, `_dyld_get_image_name` ×2, `_strlen`
- **other jobs with checks:**
  - job 22: `_dyld_get_image_vmaddr_slide`, `_dyld_get_image_header`, `_dyld_get_image_name`
  - job 4: `getfsstat`
  - job 10: `lstat`
  - job 6: `objc_getClass`
  - job 8: `dlsym`, `dladdr`
  - job 18: `dladdr`

**Not checked:** `task_info`, `mach_vm_read_overwrite`, `malloc`/`free`/`bzero`/`memcpy`/`memcmp`/`posix_memalign`. `task_info` and `mach_vm_read_overwrite` are the very APIs that feed check (b), which is a weak spot.

**(b) dyld shared-cache check**, done next to each prologue check:
- `task_info(mach_task_self, TASK_DYLD_INFO=17)`. If it fails, the code goes to 0x2be4db4: it reads errno and hits `brk #1`, an immediate SIGTRAP.
- `mach_vm_read_overwrite(all_image_info_addr, 0x170)`, then `if (*(u64*)(aii+0xB0) /*sharedCacheBaseAddress*/ > (u64)api_ptr) -> DETECT`.

So a GOT or fishhook rebinding to a target below the shared cache base, such as a tweak dylib or an anonymous mapping, is detected.

**On detection:** there is **no fallback to SVC and no report flag or field**. The code branches to a crash block, with one block per (job, API), 90 in total (sec. 6). I confirmed this dynamically:
- patching `getsectiondata` with `LDR X16,#8; BR X16` → job 20 enters the crash block (getppid SVC at 0x2be52d4) → `EmulatorCrashed ... at 0x0` (`run_hook/`);
- injecting `BCR0.E=1` from `thread_get_state` → crash block 0x2be5734 → PC=0 (`run_bcr/`).

## 5. Anti-debug (c), inside each of the four jobs

Direct SVCs. Numbers were checked at runtime with the harness SVC hook. x16 is loaded from rodata via the helpers 0x2b5a5bc / 0x2b5cddc / 0x2b5d1ac.

| check | job20 site | detail | on detection |
|---|---|---|---|
| getppid (39) | 0x2be39d8 | `cmp w0,#1; b.ne crash` (parent must be launchd) | crash |
| getpid (20) | 0x2be3a3c | for mib | – |
| sysctl (202) | 0x2be3aa0 | mib {CTL_KERN=1, KERN_PROC=14, KERN_PROC_PID=1, pid} (const 0x93b07b0 = {1,14}), oldlen 0x288; `if ret==0 && kp_proc.p_flag(+0x20) & 0x800 (P_TRACED)` | crash (a sysctl failure is ignored) |
| task_threads | 0x2be3c24 | non-zero kern_return | crash |
| thread_get_state(flavor 15 = ARM_DEBUG_STATE64, count 0x82) | 0x2be3dd4 | for every thread: any `bcr[i] & 1` (i=0..15, offset 0x80+8i) | crash (only BCR is checked; WCR, i.e. watchpoints, and BVR are not) |

Job 21 has the same SVCs at 0x2be64f4/0x2be6558/0x2be65bc, and job 7 at 0x2be8eb8/0x2be8f1c/0x2be8f80. Jobs 20/21/7 repeat the set (2nd copy) only on the hit path. Job 24 runs both copies. No csops call appears in these four jobs; csops is in job 15.

## 6. (b) The 90 "dup trap" crash sites

List: `traps_list.txt` / `traps.json`, scanned offline over 0x2b50000-0x2d45000. Columns: trap address, crash-block start, getppid SVC, function, job, incoming branches. Distribution:

| job | crash sites |
|---|---|
| job22 | 13 |
| job24 | 12 |
| job20 | 12 |
| job21 | 12 |
| job7 | 12 |
| job4 | 6 |
| job8 | 6 |
| job10 | 5 |
| job6 | 5 |
| job25 | 5 |
| job18 | 1 |
| outlined crash fn 0x2c7b5cc | 1 |

The outlined function 0x2c7b5cc is called from 0x2be5d48, 0x2be7f84 and 0x2bea4d8, the image-name-hook crash in jobs 20/21/7.

Each crash block (e.g. 0x2be5734) does the following:
1. `ppid = getppid()` (direct SVC 39);
2. `std::thread::sleep(1s)` (0x2d40260 → nanosleep loop);
3. `thread::current()` (0x2d3b248), then a random u64 from the thread RNG (0x2b5d6ec), then Arc drop. The result is x21 → x15;
4. `x30 = *(u64*)decrypt(0x94394e0-0xfbcb, 0x29e084453a04ff78)` = `*(0x94394e0)` = **0**. That address is in read-only `__TEXT,__const`, and all 90 sites resolve to it (`trap_x30.json`);
5. if `ppid <= 100`, go through a jump table indexed by ppid:
   - `[0]` → `ret` (x30=0);
   - `[1]` → the clobber path below;
   - `[2..100]` → garbage targets;
6. otherwise (and for ppid 1), take the clobber path:
   - x0=0, x1=~0, x2/x3 = ppid&0, then x4..x29 loaded from stack junk;
   - `sub sp, sp, x15` (random stack pivot);
   - `br x30` → **PC = 0**.

The trailing `mov x16,#0x29 (dup); svc #0; udf #0` always follows the unconditional `br x30`, so it is **dead code and never reached**. It is decoy or padding. In practice every path ends in EXC_BAD_ACCESS at pc=0 on the pool worker thread, about 1 s after detection, with garbage registers and a garbage SP. **The ppid==100 "developer backdoor" from earlier public notes does not exist:** index 100 is a garbage jump.

Trigger conditions, i.e. what branches into a crash block:
- the 5 prologue-pattern branches of each hook check;
- the shared-cache-base check (`b.hi`);
- `getppid != 1` (`b.ne`);
- P_TRACED (`tbnz #11`);
- `task_threads` failure (`cbnz`);
- any BCR enable bit.

Malloc failure goes instead to `handle_alloc_error` (0x32f6288), and `task_info` failure to `brk #1` (0x2be4db4).

## 7. Corrections to earlier public notes (0.38.0)
- "ppid==100 backdoor": false. All ppid values end at PC 0.
- "crash_and_burn ... nanosleep, Arc::clone": the sleep is exactly 1 s (`thread::sleep`). The random stack pivot comes from the thread RNG. The branch target is a constant NULL read from `__TEXT`.
- "Pattern 5 bare RET": not present. The MOVZ check scans *forward* from the entry, not backward.
- "csops in hook detectors": not present in jobs 7/20/21/24. They use getppid, getpid and sysctl(P_TRACED).
- "dyld check field_at_0x120": the dump is at sp+0x70, so the field is aii+0xB0, `sharedCacheBaseAddress`, compared against the API pointer.
- Result struct "path_hash": wrong. A is the plain image path, V1-encoded in JSON. B.A is index+1 (or the number of images enumerated) and B.B is `_dyld_image_count()`.
- "Dylib blacklist 11 entries, memcmp at 0x27025B0": job 24 has **21** entries, matched as case-insensitive substrings.

## 8. Files

- Crash traps and inline-hook check sites: `data/maps/1.2.0-antitamper.json` (regenerated by `tools/diff/extract.py`).
- Scan needles, blacklist, job roles: `data/build/1.2.0.json`, `data/maps/1.2.0-jobs.json`.
- Disassembly: `python3 tools/common/arm.py --framework UF <addr> [n]`.
- Dynamic confirmation: `tools/emu/warden_emu.py fp --dump-blacklist` (21/7 scan acceleration and blacklist dump built in).

## 9. Open items
- `PLANT_NEEDLE` (into the exe `__cstring`) cannot work because the exe's `__cstring` is only 0x25 bytes; use `PLANT_UF`.
- The 40-byte tail (+0x30..+0x58) of the job-24 message is not serialized. Its meaning is unverified (probably StrSearcher state).
- The jump-table targets for ppid 2..100 were not individually decoded (they point into non-code); all are assumed to crash.
- getppid != 1 and P_TRACED were not triggered dynamically. Only the prologue-hook and BCR paths were confirmed by emulation; the others come from static reading.
- No IDA annotations were made, because the database was not open in the mesh.
