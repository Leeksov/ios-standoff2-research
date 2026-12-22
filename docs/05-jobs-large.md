# 05 — Large jobs: mounts, code hash, hooked-function table, CR probes


Common preamble in every large job: task_info(TASK_DYLD_INFO), then mach_vm_read_overwrite of dyld_all_image_infos (0x170 bytes). It compares `sharedCacheBaseAddress` (aii+0xb0) against a libSystem function pointer taken from the GOT and jumps to the crash trap if the function is below the cache base (i.e. not inside the shared cache). Then task_threads + thread_get_state(flavor 15 = ARM_DEBUG_STATE64, count 130), which checks hardware breakpoints. Before each libc/dyld call it also runs the prologue-pattern hook check described in CONTEXT.
Bulk padding: jobs 6 and 23 (and others) build a Vec of about 0x47-byte decrypted decoy strings and then free it without using it. This is why #23 is 54 KB.

```mermaid
flowchart LR
    P0["_dyld_get_image_name(0)<br/>→ .app directory"] --> W["walk images until NULL<br/>(count → D.D.B.A)"]
    W --> F{"path starts with .app dir?"}
    F -->|yes| SEC["__TEXT sections with prefix:<br/>__text il2cpp __cstring __ustring<br/>__objc_stubs __objc_methname<br/>__objc_classname __objc_methtype<br/>__stubs __stub_helper"]
    SEC --> H1["SHA-512 per section"]
    H1 --> SORT["sort digests bytewise<br/>concatenate"] --> H2["SHA-512 → uppercase hex = D.D.A"]
    CNT["_dyld_image_count() → D.D.B.B"]
```


## Job #22 0x2c5bb20 -> tag10 -> D.D  (VERIFIED, hash reproduced offline)
Code of interest is at 0x2c69000-0x2c6c100. SHA-512 compress = **0x2d3d114**(state, data, nblocks) (K constants inline). IV is at 0x9ed0d90.

**D.D.A algorithm** (reproduced exactly: `605ECB78…277312`):
1. `p0 = _dyld_get_image_name(0)`; `prefix = dirname(p0)` (the .app bundle dir, len 0x5d in emu).
2. `for i = 0..` until `_dyld_get_image_name(i) == NULL`: slide, header, name. If `strlen(name) >= len(prefix)` and `memcmp(name, prefix, len(prefix)) == 0`, the image is "in bundle". In practice that means Standoff2 plus every framework/dylib inside the .app, **including any tweak dylib injected into the bundle**.
3. For each LC_SEGMENT_64 whose segname is `__TEXT`, it hashes every section with nsects>0 whose 16-byte sectname **starts with** one of these names (memcmp over len(name), so this is a prefix match):
   `__text, il2cpp, __cstring, __ustring, __objc_stubs, __objc_methname, __objc_classname, __objc_methtype, __stubs, __stub_helper`
   Each section gets its own SHA-512, read from memory at slide+sect.addr.
4. It sorts the 64-byte digests bytewise, concatenates them, and computes SHA-512 again. The output is uppercase hex.
   - For this build there are 15 digests (Standoff2: 6, UnityFramework: 9). The emulator trace shows the final 7.5 blocks hashed in sorted order (0x2c6bea0 / 0x2c6c008).
   - The earlier public notes' list (`__data`, `__const`, `__objc_classref`) is **wrong**. The real list includes `il2cpp` and `__objc_methtype`, and only __TEXT is hashed. The earlier notes' "merge-sort + rehash" is correct.
   - Offline: `python3 tools/hash/dd_hash.py --app <Standoff2.app>` prints the exact value. Both on-disk files have cryptid 0, so on a FairPlay-decrypted device the memory matches the file.

**D.D.B (verified by mutation, run2):**
- **B.A** = the number of images walked by `_dyld_get_image_name(i)` until it returns NULL. Truncating names at 63 gave B.A=63.
- **B.B** = `_dyld_image_count()`. Forcing it to 67 gave B.B=67.
- Changing all_image_infos.infoArrayCount changes neither field.
- The same pair appears in D.E/F/G/J (jobs 24/20/21/7). There B.B is also `_dyld_image_count` (it followed the 67), but B.A stayed 68 even when names were NULL from index 63. Those jobs must count images another way, probably headers until NULL. That is for the small-jobs owner to confirm.

Embedded anti-debug in job 22 (0x2c69180-0x2c69b70, done twice):
- direct svc getppid; if the result is not 1, the trap path runs.
- getpid, then direct sysctl {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid}; if `p_flag & P_TRACED (0x800)`, the trap path runs.
- the sharedCacheBase check described above.
The trap path is at 0x2c7acf8 / 0x2c7a828: getppid svc, then 0x2d40260 (sleeps exactly 1 s; i64::MAX is only a per-chunk limit), then `x30 = *(0x94394e0) = 0`, stack pivot, `br x30` → PC 0 ([08 §4](08-static-closeout.md)). There is no stall and no abort.

> **Device value.** The emulator loads only `Standoff2` and `UnityFramework`, giving `605ECB78…`. A device also hashes the 56 binaries in `Frameworks/`; over the full IPA `tools/hash/dd_hash.py` gives `8005A264…`.

## Job #18 0x2ba9514 -> tag11 -> D.I  (verified by run3/run7)
The real body is at 0x2bb6200-0x2bb6760. A static table of 5 entries (stride 0x20: name ptr, len, len, fnptr) is built at 0x2bb6218. **The function pointers come from UnityFramework's GOT** (dyld-bound imports):

| # | A | GOT slot |
|---|---|---|
| 0 | open | 0xacd0938 |
| 1 | task_info | 0xacd0e38 |
| 2 | dlsym | 0xacd04c8 |
| 3 | dladdr | 0xacd04a8 |
| 4 | _dyld_get_image_name | 0xacd01d8 |

For each entry, after the hook check on dladdr and the sharedCache check:
`dladdr(fnptr, &info)`, then B = `Path(from_utf8_lossy(info.dli_fname)).file_name()` (0x2d30654 lossy, 0x2d41044 components; it checks the leading '/').
The 0x58-byte output element has this layout:

| offset | contents |
|---|---|
| +0 | A (name) |
| +0x18 | B (String) |
| +0x30 | E: Vec<u32> of len 2 = `*(u64*)fnptr`, i.e. **the first 2 instruction words at the GOT target** |
| +0x48 | **C = fnptr (GOT value)** |
| +0x50 | **D = info.dli_saddr** |

Proof: run3 forced dli_saddr += 0x10, and only D changed.
Emu values: E for open = `D10083FF A9017BFD` (`sub sp,#0x20; stp x29,x30`).
- A rebinding hook (fishhook-style GOT patch) shows up as a changed C/B/D.
- An inline hook shows up as a changed E (e.g. 0x58000050/0xD61F0200 appeared verbatim, run7).
- Job 18 does not judge any of this itself. The raw values go to the server.
- ~~**D.I.B is not from job 18.** The message is just tag plus Vec; bytes 1..7 are stack garbage. It stayed 0 under C≠D and under prologue patching, and it is not produced by jobs 9/10/11/13/16/17/23 (run9). **OPEN**: probably computed in the FP main or by another tag.~~ Superseded: D.I.B is `sharedCacheBaseAddress`, written by job 18 at msg+0x20 ([08 §1](08-static-closeout.md)).

## Job #4 0x2b7f374 -> tag18 -> **B.D** (verified, run4)
Calls `getfsstat(NULL,0,0)` for the count, then malloc(n*0x878), then `getfsstat(buf, sz, MNT_NOWAIT=2)` (0x2b8c58c / 0x2b8d1ec).
It keeps every statfs64 with `f_flags & MNT_ROOTFS (0x4000)` **or** `f_mntonname == "/"`.
It pushes a 0x30 element = { **A = f_mntfromname**, **B = f_fstypename** } as two Strings.
Example: `B.D=[{A:"com.apple.os.update-…@/dev/disk0s1s1", B:"apfs"}]`. This exposes a non-sealed or remounted root FS (rootful jailbreak: mntfrom `/dev/disk0s1s1`, rw).
It was empty in emulation because chomper's getfsstat returns 0, so the code goes straight to 0x2b8d080. There is no filtering by snapshot name, so all root mounts are reported.

## Job #23 0x2b9ba10 -> tag20 i32 -> **D.A** (verified, run9)
Almost all 54 KB is the decoy decrypted-strings Vec (built, then freed). The only real work is at 0x2ba8234: a direct `svc` with x16 = 39 (**getppid**), and the result is stored as `{tag 0x14, i32 ppid}`.
- **D.A = parent pid**. It is 1 (launchd) normally; under Xcode/debugserver or a frida spawn it is something else.
- Mutating the i32 to 7 gave D.A=7.
- This job is not an integrity check.

## Jobs #6 0x2beb690 and #8 0x2c077f4 (CR-only, input-driven)
Both take a **`&Vec<String>` from the challenge** as closure data (x0 -> [sp,#0x200], elements are 0x18-byte Strings). I verified this by running each in the FP harness in place of job 4 with a synthetic Vec (run6, run8).
- **Job 6 -> tag12**: for each name, `objc_getClass(name)`. It returns the **first name whose class exists** as a String. In emu, `[NoSuchClassXYZ, UIView, NSString]` returned "UIView" and stopped. This is server-driven ObjC class presence probing (tweak/ImGui classes, etc.).
- **Job 8 -> tag13**: for each name, `dlsym(RTLD_DEFAULT=-2, name)`. For the first symbol that resolves, it calls `dladdr`. It returns `{dli_fname (lossy, full path), requested name, dli_sname, address}`. In emu, `[no_such_sym_xyz, dlsym, open]` returned `{"libdyld.dylib","dlsym","_dlsym",0x210056e4}`. This is server-driven symbol presence probing plus an owner-image check (e.g. MSHookFunction, frida symbols).
- Both include the same anti-debug/shared-cache preamble and decoy-string padding.

## Other field mappings found on the way (mutation run9 / run5)
- **D.H <- job19 (tag1) Vec<String>**: fabricating a "TESTSTR" element made it appear as D.H[0].
- job10 (tag15) String -> **B.C**; job11 (tag16) String -> **B.A**.
- Bools B.B, C.A, D.B, D.C come from jobs {13 frida-tcp, 17 P_TRACED, 9, 16}. All 4 flipped together in run9; the one-to-one pairing is not resolved (one run per job would settle it).

## Open items
- D.I.B source. Look in the FP main serialization; tag11 only carries the Vec.
- Pairing of the 4 bools (B.B / C.A / D.B / D.C) with jobs 9/13/16/17.
- How jobs 20/21/7/24 compute their B.A image count (it stays 68 when names go NULL).
- ~~Trap path 0x2c7acf8 abort?~~ closed: it is the common crash trap ([08 §4](08-static-closeout.md)).
- On a real device, D.D.A includes any extra dylibs in the bundle's Frameworks/. This IPA has only UnityFramework.framework.
