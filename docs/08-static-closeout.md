# 08 — Static close-out: D.I.B, job 24, CR first hit, crash path, csops, strings

All addresses are UnityFramework vmaddrs (imagebase 0; file offset == vmaddr for `__TEXT`).
Most of the work was offline (capstone and unicorn on the file). Confirmation runs used harness copies.

| Location | Contents |
|---|---|


IDA: one batch of 7 comments was sent (0x2bb6340, 0x2bc2f78, 0x2be22a8, 0x2be2280, 0x2d40260, 0x2bf89e0, 0x2c14b7c). The bridge dropped during that call, so they may or may not be applied. Per the IDA rules, all further work was done offline.

---

## 1. D.I.B is `dyld_all_image_infos.sharedCacheBaseAddress` (job 18)

### Data path

| Step | Address | Evidence |
|---|---|---|
| FP main, tag-11 handler | 0x2cd5e88 → 0x2cd5fa8 | Frees the old Vec in slot sp+0xc30, then `ldp q0,q1,[x20]; ldr x8,[sp,#0xb10]; stp q0,q1,[x8]`. It copies **32 bytes = msg+0x08..msg+0x28**: Vec{ptr,cap,len} plus the u64 at **msg+0x20**, which is D.I.B. |
| Job 18 epilogue | 0x2bc2f54..0x2bc2f78 | `ldp q0,q1,[sp,#0x200]`, then the bytes are shifted into the message: `strb #0xb,[x23]` (tag) and `str x8,[x23,#0x20]`. So msg+8 = [sp+0x200] (Vec ptr), +0x10 = [sp+0x208] (cap), +0x18 = [sp+0x210] (len), **+0x20 = [sp+0x218]**. |
| Only writer of [sp+0x218] | 0x2bb6340 | `ldr x8,[x28,#0x140]; str x8,[sp,#0x218]` with x28 = sp+0x250 |
| Source buffer | 0x2bb62bc..0x2bb6320 | `task_info(mach_task_self, TASK_DYLD_INFO=0x11, sp+0x250, &cnt)` (0x2bb62c0), then `mach_vm_read_overwrite(task, all_image_info_addr=[sp+0x250], 0x170, sp+0x2e0, &outsz)` (0x2bb6320). |
| Offset arithmetic | — | sp+0x250+0x140 = sp+0x390 = sp+0x2e0 + **0xb0**, which is `dyld_all_image_infos.sharedCacheBaseAddress` |

The value is copied as-is. Job 18 does not compare it with anything at this site. If `task_info` fails, the job goes to 0x2bc4998: errno, then tag 0x17, and the field stays 0.

**Meaning.** D.I.B is the runtime (slid) base address of the dyld shared cache, as dyld's all_image_infos reports it. The server receives it next to each D.I.A[i].C (GOT value) and .D (dli_saddr). With it, the server can check that `open/task_info/dlsym/dladdr/_dyld_get_image_name` all resolve inside the shared cache, i.e. `base <= C < base + cache size`, and can derive the shared-cache slide. On a real device it is a value like 0x1_8xxx_x000. In the emulator it is 0 because the harness all_image_infos buffer is zero-filled, which is why the earlier mutation runs always saw 0.

### Confirmation (emulator)

| Run | Change | Decoded D.I.B |
|---|---|---|
| `runs/dib_patch` | recv hook: `PATCH={"11":[[32,"efbeadde00000000"]]}` (msg+0x20 = 0xdeadbeef) | **3735928559 = 0xdeadbeef** |
| `runs/dib_scb` | `AII_SCB=0x7000`: `*(u64*)(all_image_infos+0xb0) = 0x7000` in the TASK_DYLD_INFO handler | **28672 = 0x7000** |
| earlier runs | none (aii zero) | tag-11 msg+0x20 = 0 |

This closes the open item in jobs_large.md. D.I.B is produced by job 18 itself, not by the main or another tag.

---

## 2. Job #24 (0x2bc510c): matching rule, counters, 40-byte tail

### Input
Job 24 matches against its **closure argument**, a `&Vec<String>`:
- `str x0,[sp,#0x210]` at 0x2bc513c;
- `ldr x8,[sp,#0x210]; ldr x10,[x8]; ldr x9,[x8,#0x10]` at 0x2bd3200..0x2bd3210 gives ptr and N = len; `str x9,[sp,#0x220]`.

Where the list comes from:
- **CR:** the server's list D.
- **FP:** the FP main builds it. Its first entry `cyinject` is decrypted in FP main at 0x2cce634..0x2cce68c (blob 0x9ed5e20-0xeaaf, helper 0x2b5c2ec, XOR 0x6126875e6a6dfe4c).

The XOR blobs decrypted inside job 24 itself are decoy churn of the usual `malloc(0x300)` pattern. This refines jobs_detectors.md §3.

### Matching algorithm, per image name and list entry (0x2bd3250..0x2bd378c)

| Step | Address | Code |
|---|---|---|
| name | 0x2bd31f0 / 0x2bd37xx | `name = _dyld_get_image_name(idx)`. The loop ends when it returns NULL; it is not driven by `_dyld_image_count`. |
| haystack | 0x2bd331c, 0x2bd332c | `strlen`, then `String::from_utf8_lossy` (0x2d30654) |
| ASCII lowercase of haystack copy | 0x2bd3410..0x2bd34fc | SIMD `+0xBF; <0x1A; OR 0x20`, scalar tail `sub #0x41; cmp #0x1a; orr lsl#5`. Only A-Z is folded; non-ASCII bytes stay as they are. |
| ASCII lowercase of entry copy | 0x2bd352c..0x2bd3604 | same folding |
| dispatch | 0x2bd3608 | `cmp x24(name_len), x27(entry_len)`. If name_len <= entry_len: equal lengths use `memcmp` (0x2bd3674), shorter means no match. If entry_len == 1: byte search (memchr-style, 0x2bd3618..0x2bd3788). Otherwise `StrSearcher::new(sp+0x270, hay, needle)` (0x2d355b4) and `next_match` (0x2b5d7f4); the result is `Option` at sp+0x510. |
| empty entry | 0x2bd3500 → 0x2be1238 | matches immediately (Rust `contains("")`) |

This is Rust `str::contains(&self, &str)` applied to the **ASCII-lowercased full path**. It is a **case-insensitive substring** match: not a suffix match, not basename equality. Entry order inside one image does not matter: the first matching entry stops the scan. The **first image** (lowest dyld index) with any match wins.

On a match (0x2be1258), the **original-case lossy path** is copied into A. Every list entry is non-empty, so the empty-name/empty-entry special case (0x2be2248 → A = "") is unreachable.

### Counters (written at 0x2be2274..0x2be22a4)
```
B.A = N * (u32) idx     ; idx = [sp+0x244] = dyld index of the matching image (0-based), or on no match the index where _dyld_get_image_name returned NULL
B.B = N * (u32) count   ; count = [sp+0x204] = _dyld_image_count() from 0x2bd29ec (stored at 0x2bd2dc0)
N   = [sp+0x220] = len(input list)
```
The entry index j is **not** added. A match at image 5 with N=21 gives 105, whatever j is.

How the server reads the pair:
- B.A < B.B means a hit at image B.A/N.
- B.A == B.B means no hit and enumeration matched `_dyld_image_count`.
- B.A != B.B with A == "" means images are hidden from or added to enumeration.

### Emulator confirmation (CR mode, 68 images)

| Case | List D | G.A | G.B.A / G.B.B | Shows |
|---|---|---|---|---|
| c0 | `UNITYFRAMEWORK` | `.../UnityFramework.framework/UnityFramework` | 67 / 68 | case-insensitive |
| c1 | `ityFramewo` | same | 67 / 68 | substring in the middle (not suffix) |
| c2 | `/PRIVATE/var/containers/bundle/` | `.../Standoff2.app/Standoff2` (image 0) | 0 / 68 | prefix and mixed case; first image wins |
| c3 | `nomatch_xyz`, `libobjc.a.dylib` | `/usr/lib/libobjc.A.dylib` | 22 / 136 | N=2; 22 = 2×11, entry index not counted |
| c4 | `nomatch_xyz`, `nomatch_abc` | "" | 136 / 136 | no match: N × images walked |

### The 40 trailing bytes (msg+0x30..msg+0x58)
These are written at 0x2be22a8..0x2be22b4 as `ldp q0,q1,[sp,#0x270]; ldr x8,[sp,#0x290]`. sp+0x270 is the `StrSearcher` that 0x2d355b4 builds (x0 = sp+0x270 at 0x2bd3388). So the tail is **stale searcher state of the last (matching) needle**:

| msg offset | Field | Run with `HookKit` planted  |
|---|---|---|
| +0x30 | StrSearcherImpl discriminant (1 = TwoWay) | 1 |
| +0x38 | crit_pos | 6 |
| +0x40 | crit_pos_back | 6 |
| +0x48 | period | 7 |
| +0x50 | byteset (bit `b & 63` for each needle byte) | 0x00108b0000000000 |

These match an offline Rust TwoWay computation for needle `hookkit`: long-period case, crit 6, period max(6,1)+1 = 7, byteset 0x108b0000000000.

On no match, the post-loop decoy decrypt (0x2bd4764: `stp q0,q0,[sp,#0x280]; str q0,[sp,#0x270]`) leaves zeros, which is what the clean run shows. The FP tag-9 handler (0x2cd5e60..0x2cd5e80) copies only msg+8..msg+0x30, and the CR handler does the same. So **the 40 bytes are never serialized**: no report meaning, just a compiler artefact of the inlined message struct.

---

## 3. Jobs #6 (0x2beb690) and #8 (0x2c077f4): the job itself stops at the first hit

| Job | Loop | Hit branch | Miss branch | Message |
|---|---|---|---|---|
| 6 (tag 12) | 0x2bf81c0: iterate `&Vec<String>` (end at [sp+0x1e0]); `CString::new` (an interior NUL goes to `brk #1` at 0x2c06cd4) | `objc_getClass` 0x2bf89dc; `cbnz x0, 0x2c05d18` **leaves the loop**. It copies the *queried* name (0x2c05d18..0x2c06c78) and stores `strb #0xc` and String at 0x2c06c7c. | free CString, `b 0x2bf81c0` (next) | one String |
| 8 (tag 13) | 0x2c14330 loop | `dlsym(RTLD_DEFAULT=-2, name)` 0x2c14b78; `cbnz x0, 0x2c15680` **leaves the loop** for the `dladdr` path (0x2c15810). If dladdr fails (0x2c1584c), A/C are "" but the hit is still returned. | free, `b 0x2c14330` | one struct {A,B,C,D} |

The message types can carry only a single result. The job returns at the first hit and later names are **never queried**, so the main has nothing to drop.

CR emulation c0 confirms this:
- A = `[NoSuchClassXYZ, UIView, NSObject]` gives `UIView` only, although NSObject also exists.
- B = `[no_such_sym_xyz, open, dlsym]` gives `{libsystem_kernel.dylib, open, _open, 0x1000c774}` only, although dlsym also resolves.

---

## 4. What the anti-debug preamble does on detection

### Triggers
These branch into a per-(job, API) crash block (90 blocks; list in `data/maps/1.2.0-antitamper.json`):
- prologue-pattern hits;
- `sharedCacheBase > api_ptr`;
- `getppid() != 1`;
- `kp_proc.p_flag & P_TRACED`;
- `task_threads` failure;
- any BCR enable bit.

Two failures crash differently, with an immediate SIGTRAP:
- `task_info(TASK_DYLD_INFO)` failure goes to `brk #1` (for example 0x2be4db4);
- a non-zero csops/sysctl return in jobs 15/17 goes to `brk #1` (for example 0x2ba9118).

### Crash block, job 22 instance at 0x2c7acf8 (all 90 share this shape)

| Address | Instruction(s) | Effect |
|---|---|---|
| 0x2c7ad30..0x2c7ad38 | helper 0x2b5a5bc, `ldr w16,[x0]; svc #0` | direct **getppid** (x16 = 39); x19 = ppid |
| 0x2c7ad40 | `bl 0x2d40260` | **`std::thread::sleep(Duration::from_secs(1))`**: w19=1 s, nanos 0, `nanosleep` loop with EINTR retry; `0x7fffffffffffffff` is only the per-chunk clamp `min(secs, i64::MAX)`. **It sleeps 1 second, not forever.** |
| 0x2c7ad44..0x2c7ad5c | `bl 0x2d3b248` (`thread::current()`, Arc++), `bl 0x2b5d6ec` (thread-RNG u64 → x21), `bl 0x2b57058` (Arc drop) | random value for the stack pivot |
| 0x2c7ad60..0x2c7ad9c | helper 0x2b5b9a8(0x94394e0-0xfbcb, 0x29e084453a04ff78) = **0x94394e0**; `ldr x30,[x0]` | 0x94394e0 lies in `__TEXT,__const` (0x93b06c0..0xa5b3ac4), which is read-only and has no fixups. Its value is **0**, so **x30 = 0** (verified offline). |
| 0x2c7ada0..0x2c7adc8 | `x2=x3=ppid; subs w2,w2,#0x64; b.hi clobber;` jump table at 0x2c7ae4c indexed by x3 = ppid | |
| table[0] → 0x2c7adcc | `ret` | x30 = 0, so PC = 0 |
| table[1] → 0x2c7add4 | clobber path | |
| table[2..100] | 94 of 101 targets lie outside the image; 7 land mid-function (e.g. 0x2b54a3c, 0x2b5a1a8, 0x2c7b754) | garbage, faults or runs off |
| ppid > 100 → 0x2c7add4 | x0=0, x1=~0, x2..x29 junk from the stack, `sub sp,sp,x15(random)`, **`br x30`** | **PC = 0** |
| 0x2c7ae44..0x2c7ae4c | `mov x16,#0x29; svc #0; udf #0` | dead: it follows an unconditional `br x30` and is never reached |

**Static conclusion.** A detection always ends in an instruction fetch at address 0, about 1 s later, on the worker thread, with junk registers and a randomly pivoted SP. For ppid 0/1/>100 this is direct; for 2..100 it goes through a garbage jump. The fetch at 0 falls inside the main executable's 4 GB `__PAGEZERO`, so the result is EXC_BAD_ACCESS (KERN_INVALID_ADDRESS at 0x0), an unhandled SIGSEGV/SIGBUS, and the **process dies**. No report is sent and no field is set. The emulator agrees (`run_hook`, `run_bcr`: crash at PC 0x0).

### Is there a "sleep forever" path (job 22 or elsewhere)? No.
- An offline scan of 0x2b50000-0x2d45000 found **exactly 90 call sites of 0x2d40260**, one per crash block, including the 13 in job 22 (e.g. 0x2c7ad40, 0x2c7a828 path). There are **no** calls to `abort`, `exit`, `_exit`, `kill`, `pthread_kill`, or `pthread_exit`.
- The only `nanosleep` call is inside 0x2d40260.
- `dispatch_semaphore_wait` appears only in the pool or thread code (0x2b51fc4.., 0x2d40368).
- The only `b .` self-loop is at 0x2d32554, the Rust abort intrinsic after `ldr xzr,[x0]` in core code. No job uses it.

So the jobs_large.md statement "0x2d40260 = sleep loop with i64::MAX that stalls the job; 0x2d3b248 likely abort" is **wrong**: it is a 1 s sleep, `thread::current()`, then the PC-0 crash.

---

## 5. Job #15 (0x2ba9040): csops flags (D.K)

### Code
| Address | Code |
|---|---|
| 0x2ba9098 | `svc #0`, x16 = 20 (getpid) |
| 0x2ba90f0 | `svc #0`, x16 = 169: `csops(pid, CS_OPS_STATUS=0, &u32 @sp+4, 4)` |
| 0x2ba90f4 | `cbnz w0, brk` (failure → SIGTRAP) |
| 0x2ba90fc..0x2ba9104 | tag 0x15, u32 stored at msg+4 |

There is **no transformation**. The FP main handler (0x2cd6020) stores the u32 at sp+0xd38. The serializer `field_u64` zero-extends it and applies the standard u64 obfuscation, `ROR64(x ^ 0x23FE0D2357ECF7A2, 22)`, which is serialization only. **D.K is the raw `p_csflags`.**

### XNU CS_* bits (bsd/sys/codesign.h, cs_blobs.h)
| Bit | Name | Bit | Name |
|---|---|---|---|
| 0x00000001 | CS_VALID | 0x00004000 | CS_ENTITLEMENTS_VALIDATED |
| 0x00000002 | CS_ADHOC | 0x00008000 | CS_NVRAM_UNRESTRICTED |
| 0x00000004 | CS_GET_TASK_ALLOW | 0x00010000 | CS_RUNTIME |
| 0x00000008 | CS_INSTALLER | 0x00020000 | CS_LINKER_SIGNED |
| 0x00000010 | CS_FORCED_LV | 0x01000000 | CS_KILLED |
| 0x00000020 | CS_INVALID_ALLOWED | 0x02000000 | CS_NO_UNTRUSTED_HELPERS (old CS_DYLD_PLATFORM) |
| 0x00000100 | CS_HARD | 0x04000000 | CS_PLATFORM_BINARY |
| 0x00000200 | CS_KILL | 0x08000000 | CS_PLATFORM_PATH |
| 0x00000400 | CS_CHECK_EXPIRATION | 0x10000000 | CS_DEBUGGED |
| 0x00000800 | CS_RESTRICT | 0x20000000 | CS_SIGNED |
| 0x00001000 | CS_ENFORCEMENT | 0x40000000 | CS_DEV_CODE |
| 0x00002000 | CS_REQUIRE_LV | 0x80000000 | CS_DATAVAULT_CONTROLLER |

### Expected values (EXPECTATION from XNU/AMFI logic, not measured on a device)
| Process state | Expected bits | Approx. value |
|---|---|---|
| **Clean App Store install, launched by SpringBoard** | VALID, HARD, KILL, ENFORCEMENT, REQUIRE_LV (iOS forces library validation), ENTITLEMENTS_VALIDATED, SIGNED; probably RESTRICT (0x800). **No** ADHOC, GET_TASK_ALLOW, DEBUGGED, PLATFORM_BINARY, RUNTIME, INSTALLER. | ≈ 0x20007301 (0x20007B01 with CS_RESTRICT) |
| Xcode/dev or sideloaded with a development profile | + CS_GET_TASK_ALLOW (0x4) | ≈ 0x2000730**5** |
| Debugger attached (debugserver/lldb ptrace attach) | XNU `cs_allow_invalid()` clears CS_KILL and CS_HARD and sets CS_DEBUGGED when CS_VALID is set: −0x300, +0x10000000. P_TRACED also triggers jobs 10/17/20-24 (crash) and D.B. | ≈ 0x30007005 |
| Unsigned or invalid pages mapped (JIT, patched code with an invalidation-tolerant JB) | CS_VALID cleared (otherwise CS_KILL kills the process), or CS_DEBUGGED set by the JB to allow it | bit 0x1 = 0 or 0x10000000 set |
| Jailbreak tooling that elevates the app (e.g. platformization) | + CS_PLATFORM_BINARY (0x04000000); some tools also add GET_TASK_ALLOW / INSTALLER | 0x04000000 set |
| Ad-hoc signed re-sign (no CMS) | + CS_ADHOC (0x2) | 0x2 set |
| Emulator (chomper `_handle_sys_csops`) | CS_HARD, CS_KILL, CS_RESTRICT, no CS_VALID: an artefact | 0xb00 |

Server-side tells: any of 0x2, 0x4, 0x10000000, 0x04000000, or missing 0x1/0x300. The exact App Store baseline still needs one real-device measurement.

---

## 6. The 7 previously partial string sites, now fully decoded offline

The current `data/maps/1.2.0-strings.json` has no `partial` status left. The 7 sites that the window emulation could not finish were either dropped as "non-string/undecoded" (pf 0.6–0.8 in `blob_emu_raw.json`) or saved with a wrong plaintext. Each was redone offline: blob from the `adrp/add` base and the pointer helper, and keys from the immediates or `__const` loads traced back to their source.

| # | Use site (helper) | Old value | Blob | Key source | **Plaintext** | Role |
|---|---|---|---|---|---|---|
| 1 | 0x2cd0af4 (0x2b5b614) | `System/Library/F` (wrong blob 0x2191) | base [sp+0x530] = 0x9ed62d3-0x2191 (0x2ccd788), helper → **0x9ed62d3** | q = file[0x9ed9ed0] via [sp+0x520] (0x2ccd7a0) | **`/.cydia_no_stash`** | job 11 path list entry #32 |
| 2 | 0x2cce65c (0x2b5c2ec) | undecoded (8 B) | base [sp+0x758] = 0x9ed5e20-0xeaaf (0x2ccdf20) | x20 ^ 0x6126875e6a6dfe4c | **`cyinject`** | job 24 image-name list, entry #1 (FP main) |
| 3 | 0x2cd3d4c (0x2b5bf44) | undecoded (18 B) | base [sp+0x2d8] = 0x9ed6ae2-0xe3cb (0x2ccdce8) | imm 0xc63e20f3ee61728b / 0x7a9f10af46287d83, d1 = file[0x9ece478] | **`/Library/dpkg/lock`** | job 11 path #99 |
| 4 | 0x2cd448c (0x2b5c7e4) | undecoded (9 B) | base [sp+0x280] = 0x9ed6bbf-0x217b (0x2ccddc4) | imm 0x2d0770cc146d470a, byte ^0x23 | **`/bin/bash`** | job 11 path #110 |
| 5 | 0x2cd4b3c (0x2b5c85c) | undecoded (15 B) | base [sp+0x238] = 0x9ed6cde-0x3675 (0x2ccde78) | imm 0x7f36524a12c25f92, w ^0x1a965655, d1 = file[0x9ece4d0], byte ^0xcf | **`/var/lib/cydia/`** | job 11 path #119 |
| 6 | 0x2c15a9c (0x2b5ac9c, job 8) | `/opt/application/config.&hi` | 0x9ed3012 | bytes 24/25: v8 = d8 = file[0x9ece0e8] (`ac 00 00 00 02 00 00 00`, loaded at 0x2c07a0c); byte 26 ^0x49 | **`/opt/application/config.ini`** | decoy |
| 7 | 0x2bf8b8c (0x2b5ac9c, job 6) | garbage (27 B) | 0x9ed3012 | x27 = 0xec073a4465252271, imm 0x33caca0762b84383, x28 = 0xa01f07563bc9f702; v9 = d14 = file[0x9ece0e8] (0x2beb8a8 → [sp+0x1c8] → 0x2bf7ea8); ^0x49 | **`/opt/application/config.ini`** | decoy |

Sites 2–5 were reproduced by unicorn (unicorn over the real code window, with only the spilled base pre-seeded). Sites 1, 6 and 7 were computed directly; see the formulas above. Sites 1–5 also match the runtime-dumped lists in the runtime-dumped job 11 path list and job 24 blacklist.

One consequence: the FP main region around 0x2cce634..0x2cd4bxx is where the main decrypts the **job 11 path list and the job 24 name list**. Only a few of these sites appear in `strings_all.json`, because most are built from immediates or loop-XOR forms. The two runtime dumps remain the complete lists.

---

## 7. Job #10 paths and job #16 "/private/", decrypted offline (no runtime log)

Method: it emulates with unicorn from the window's `adrp` to the `from_utf8`/malloc consumer and captures the buffer. The `arm-apple-darwin9` NEON case was computed directly.

| Job | Site → helper | helper(base, key) → blob | Data key | Plaintext |
|---|---|---|---|---|
| 10 | 0x2b7dc0c → 0x2b5aee8 | (0x9ec6607, 0xd689f33f51c31b95) → 0x9ed2e93 | imm 0xb63d88eb79ed143e / w 0xe33d841b / b 0x44 | `/Applications` (+NUL) |
| 10 | 0x2b7dd24 → 0x2b5b8c0 | (0x9ed152f, 0xd011d20336fc2590) → 0x9ed2ea0 | imms at 0x2b7dd38..0x2b7dd7c; then `str::from_utf8` (0x2d304e4) on sp+0x68 | `/var/stash/Library/Ringtones` |
| 10 | 0x2b7dddc | (0x9ed2aef, 0xac008bb4f694fd85) → 0x9ed2ebc | imm | `/var/stash/Library/Wallpaper` |
| 10 | 0x2b7de98 | (0x9ecd4ad, 0x19a99c6abaf23aed) → 0x9ed2ed8 | imm | `/var/stash/usr/include` |
| 10 | 0x2b7df6c | (0x9ecbd8e, 0x6f394919aafb5fa9) → 0x9ed2eee | imm | `/var/stash/usr/libexec` |
| 10 | 0x2b7e040 | (0x9ecc79b, 0x975e7b416d567160) → 0x9ed2f04 | imm | `/var/stash/usr/share` |
| 10 | 0x2b7e0ec → 0x2b5bec8 | (0x9ec656a, 0xf4a05225f1ccea40) → **0x9ed2f18** (helper emulated) | NEON: blob[0:16] ^ file[0x9ed9e20], blob[16:32] ^ file[0x9ed9e10] | `/var/stash/usr/arm-apple-darwin9` |
| 10 | 0x2b7e184 → 0x2b5b418 | (0x9ed0b28, 0xdb3ad67cbe633ff6) → 0x9ed2f38 | w ^ 0x7c4f4a29 (0x2b7e1a0) | `/var` (+NUL), the canary |
| 16 | 0x2b7d72c → 0x2b5d104 | (0x9ec54c2, 0x17579ae158ffbcee) → 0x9ed2e8a | x ^ 0x028314914388bd44, byte ^ 0xb9 | `/private/` |

These agree with the runtime-log values in jobs_small.md, which closes that open item.

---

## Corrections to earlier notes
- jobs_large.md: "D.I.B not from job 18 / probably FP main" is wrong. It is job 18's msg+0x20 = `sharedCacheBaseAddress` (§1).
- jobs_large.md: "trap path: 0x2d40260 sleep loop with i64::MAX stalls the job; 0x2d3b248 likely abort" is wrong. It is a 1 s `thread::sleep`, then `thread::current()`, then RNG, then a PC-0 crash. There is no sleep-forever anywhere (§4).
- jobs_detectors.md §3: job 24's list is its **input** (FP: built by the main; CR: the server's list D), and the multiplier is len(list). The in-job decrypts are decoys.
- jobs_detectors.md: 0x2be2248 is reached only for an empty name with an empty entry (A = ""), never with the real lists.
- fp_main.md: "7 sites remain partial" is now resolved (§6). `System/Library/F` in `strings_all.json` is a mis-resolved blob; the correct value is `/.cydia_no_stash`.
- cr.md open items: job 24 semantics (case-insensitive substring, first image wins, B.A = N×idx) and job 6/8 first-hit behaviour (in-job early exit) are now established (§2, §3).
- Earlier public notes (0.38.0): the "ppid==100 developer backdoor" stays refuted. Entry 100 of the ppid jump table is a garbage target outside the image.
