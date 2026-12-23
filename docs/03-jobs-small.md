# 03 — Small jobs: filesystem, package and process checks

Method: offline capstone disassembly, `LC_FUNCTION_STARTS` bounds, GOT binds via `xcrun dyld_info -fixups`, and the
emulation bench ([09](09-emulation.md)) instrumented to dump job inputs/outputs, force `access`/`lstat` results and
**override Msg payloads with sentinels** to map each tag to its report field.

```mermaid
flowchart LR
    subgraph B["B: filesystem"]
        J11["job 11: access × 127<br/>(raw svc 33)"] -->|"first hit, last = bundle"| BA["B.A"]
        J10["job 10: lstat /Applications,<br/>/var/stash/…, /var"] -->|"first symlink/file, last = /var"| BC["B.C"]
        J16["job 16: write /private/&lt;rnd&gt;"] --> BB["B.B"]
    end
    subgraph C["C: package"]
        J9["job 9: access embedded.mobileprovision"] --> CA["C.A"]
        J12["job 12: LC_ENCRYPTION_INFO cryptid"] --> CB["C.B"]
        J14["job 14: count LC_LOAD_DYLIB"] --> CC["C.C"]
        J5["job 5: XXH3-64 data.unity3d"] --> CD["C.D"]
    end
    subgraph D["D: process"]
        J23["job 23: getppid (svc 39)"] --> DA["D.A"]
        J17["job 17: sysctl P_TRACED (svc 202)"] --> DB["D.B"]
        J13["job 13: connect 127.0.0.1:27042"] --> DC["D.C"]
        J19["job 19: environ FNV-1a"] --> DH["D.H"]
        J15["job 15: csops status (svc 169)"] --> DK["D.K"]
    end
```


## Tag -> report field (empirically proven with sentinels, runs r1-r3)

| job | fn | tag | Msg payload | main slot (dispatch 0x2cd5d54) | report field |
|---|---|---|---|---|---|
| 5  | 0x2b6099c | 4  | `+8 Vec<{String path; u64 xxh3}>` (stride 0x20) | vec @sp+0xc08 | **C.D[] {A=path, B=hash}** |
| 9  | 0x2b624e0 | 17 (0x11) | `+1 u8 bool` | sp+0xc2c | **C.A** |
| 10 | 0x2b7db94 | 15 (0x0f) | `+8 String{ptr,cap,len}` | via [sp+0xb60] | **B.C** |
| 11 | 0x2b625f8 | 16 (0x10) | `+8 String{ptr,cap,len}` | via [sp+0xb68] | **B.A** |
| 12 | 0x2b606e4 | 3  | `+4 u32` | sp+0xc28 | **C.B** |
| 13 | 0x2ba911c | 8  | `+1 u8 bool` | sp+0xd3d | **D.C** |
| 14 | 0x2b621cc | 2  | `+8 u64` | sp+0xc20 | **C.C** |
| 15 | 0x2ba9040 | 21 (0x15) | `+4 u32` | sp+0xd38 | **D.K** |
| 16 | 0x2b7d584 | 14 (0x0e) | `+1 u8 bool` | sp+0xc00 | **B.B** |
| 17 | 0x2b9b914 | 19 (0x13) | `+1 u8 bool` | sp+0xd3c | **D.B** |
| 19 | 0x2bc4ec0 | 1  | `+1 junk byte; +8 Vec<String>` (stride 0x18) | vec @sp+0xd20 | **D.H[]** |
| 23 | 0x2b9ba10 | 20 (0x14) | `+4 i32` (sign-extended) | sp+0xc50 | **D.A** |

Sentinel proof (r1): job14=0x1111 -> C.C=4369, job12=0x2222 -> C.B=8738, job23=0x3333 -> D.A=13107, job15=0x4444 -> D.K=17476,
job10 "JOB10_STR" -> B.C, job11 "JOB11_STR" -> B.A, job19 ["JOB19_A=1","JOB19_B=2"] -> D.H. Bools: r1 {9,13} -> C.A,D.C; r2 {9,16} -> C.A,B.B; r3 {9,17} -> C.A,D.B.
Error path of every job = tag 0x17 (empty) -> field keeps default (0/false/"").

**Corrections vs. earlier public notes (0.38.0)**: D.A is NOT a global hash, it is `getppid()`. D.B is P_TRACED (not file JB check), D.C is the Frida-port probe
(not P_TRACED), B.B is the sandbox write test, B.C is the symlink check (canary "/var"), D.K is csops flags (not SHA-512), job15 is getpid+csops (not kill).
Vtable idx 0-3 (0x2b549b4/cc/e4, 0x2b54a14) are NOT jobs: they are serde `Visitor::expecting` impls writing
"struct DataContainer", "a string", "struct ReportRequest", "a sequence" (write_str via formatter vtable). Renamed in IDA.

## Per-job details

### Job 5 — data-file hash (C.D)  0x2b6099c (0x1830 bytes)
- Input (from main): `Vec<String>` of files; emulated = 1 entry `<bundle>/Data/data.unity3d` (realpath'd, `/private/var/...`).
- For each: Rust `File::open` (OpenOptions read, O_CLOEXEC) -> `read(fd, buf, 10000)` loop -> streaming **XXH3-64, seed 0** (xxhash-rust Xxh3; constants
  PRIME_MX1 0x165667919E3779F9 @0x2b620ec, PRIME32_1 0x9E3779B1 @0x2b60a78, PRIME64 0x9E3779B185EBCA87 @0x2b62080) -> close.
- Verified offline: `xxhash.xxh3_64_intdigest(data.unity3d)` = **10114154827141908376** == emulated C.D[0].B (xxh64/xxh32/xxh3_128 do not match). It is the whole
  171 MB file, not first 8 bytes of SHA-256.
- APIs: libc `open/read/close` imports (no SVC). Clean value = XXH3 of the shipped data.unity3d for this build; modded assets -> different hash.
- Spoof surface: server compares against per-build expected hash; a modified file must be hidden from open/read (FS redirection) or the Msg rewritten.

### Job 9 — embedded.mobileprovision (C.A)  0x2b624e0 (0x118)
- `0x2cb0ae4` = current exe dir (realpath of main exe) ; join plain literal `"embedded.mobileprovision"` @0x9ed0d66 (len 0x18) ; `CString` ; 
- `access(path, F_OK)` via **direct SVC 33** @0x2b62594 (x16 = ror32(0xd58ee367 ^ 0x958ee36f, 30) = 0x21).
- Value = (access==0). App Store install: false. Sideloaded / dev / enterprise / AltStore-resigned: true. (r4 forced -> tag 0x11 byte 1 -> C.A=true.)
- Spoof surface: raw svc, so libc hooks are useless; needs kernel-level/syscall-hook or file removal.

### Job 10 — symlink/stash check + inline anti-debug (B.C)  0x2b7db94 (0x17e0)
- Decrypts 7 path strings (helpers 0x2b5aee8,0x2b5b8c0,0x2b5a5e0,0x2b5c318,0x2b5d5a4,0x2b5a4d8,0x2b5bec8) + 4-byte "/var" (XOR 0x7c4f4a29 @0x2b7e1a0).
  Order lstat'ed: `/Applications`, `/var/stash/Library/Ringtones`, `/var/stash/Library/Wallpaper`, `/var/stash/usr/include`, `/var/stash/usr/libexec`,
  `/var/stash/usr/share`, `/var/stash/usr/arm-apple-darwin9`, `/var` (canary, last).
- For EVERY path iteration, before lstat:
  - prologue inline-hook check (LDR-lit 0x58000050 / ADRP+BR / MOVZ chain / BRK 0xd4200000 / B imm) of GOT `task_threads`(0xacd0e48), `thread_get_state`(0xacd0e70),
    `vm_deallocate`(0xacd0f28), `lstat`(0xacd0800);
  - `task_info(mach_task_self, TASK_DYLD_INFO=0x11)` + `mach_vm_read_overwrite(0x170)` of dyld_all_image_infos; crash if `sharedCacheBaseAddress (+0xb0) > &lstat`
    (i.e. lstat rebound outside shared cache / fishhook);
  - direct SVC getppid (x16=39, 0x2b7e4b8; svc_numbers.json static value 335799210 is WRONG, runtime shows SYS_getppid) — crash if ppid != 1;
  - direct SVC getpid (20) + sysctl (202) {CTL_KERN,KERN_PROC,KERN_PROC_PID,pid} -> crash if kp_proc.p_flag & P_TRACED (0x800);
  - `task_threads` + `thread_get_state(flavor 15 ARM_DEBUG_STATE64, count 130)` -> crash if any of 16 BCR/WCR enable bits set; `vm_deallocate`.
  - "crash" = branch to 0x2b7ef18/0x2b7f08c/0x2b7f200/0x2b7ed90: getppid svc then svc-41 trap blocks (sp pivot/udf) => process dies, no report.
- `lstat(path)`; if `st_mode & 0xA000` (S_IFLNK or S_IFREG) -> return that path as String (first hit) -> tag 0x0f.
- **Clean real device: B.C = "/var"** (/var is a symlink to /private/var on iOS) — canary. Emulator gives "" because host /var is a dir.
  Old JB with stashing (symlinked /Applications or /var/stash/...) -> that path. B.C == "" on a real device => lstat hooked/sandboxed/faked.
- Proven: r4 (force /var S_IFLNK) -> B.C="/var"; r5 (force /var/stash/usr/include) -> B.C="/var/stash/usr/include".

### Job 11 — JB path existence (B.A)  0x2b625f8 (0x1af8c, CFF/junk heavy)
- Input from main: `Vec<String>` of **127 paths** (decrypted by main), full list `data/maps/1.2.0-job11-paths.json` (captured from the genuine decode in emulation; order fixed across runs). Includes the jokes
  `https://www.youtube.com/watch?v=dQw4w9WgXcQ` (first) and `1000$ anticheat`, and as the **last entry the app bundle dir** (realpath, `/private/var/containers/Bundle/Application/<UUID>/Standoff2.app`) = canary.
- Loop @0x2b6f064: `access(path, F_OK)` via **direct SVC 33** @0x2b6f0dc; first path with result 0 is returned (tag 0x10). No hit -> empty String.
- Large body = inlined junk: builds/drops a 0x300-byte list of random strings (same template as job23; `eor x5,x5,x5` black_box).
- **Clean device: B.A = app bundle path** (canary always exists). JB: first JB artefact path (e.g. `/bin/sh`, `/var/jb`, `/Applications/Sileo.app` ...).
  B.A == "" on a real device => access() faked for everything. Proven r4 (bundle ok -> B.A=bundle path), r5 (/bin/sh ok -> B.A="/bin/sh").
- Spoof surface: raw SVC -> only kernel/sandbox-level hiding (path not visible) works; result must still equal the bundle path.

### Job 12 — main exe cryptid (C.B)  0x2b606e4 (0x2b8)
- `std::env::args()[0]` (argv[0]) -> open/read whole file (fstat size, `read`), `close` -> Mach-O parser 0x2b499d0 (goblin-like enum, entries 0x148 bytes).
- If plain Mach-O: find load command enum raw tag 0x2c (LC_ENCRYPTION_INFO_64) or 0x2b (LC_ENCRYPTION_INFO) and return u32 at entry+0xc = **cryptid**.
  Emulated entry dump: `2c000000 00400000 00400000 00000000` = cryptoff 0x4000, cryptsize 0x4000, cryptid 0.
- App Store (FairPlay) binary on disk: cryptid=1. Decrypted/cracked/re-signed IPA: 0 (our dumped IPA -> 0). Not Mach-O / no cmd -> 0; parse error -> tag 0x17.
- APIs: libc open/read/fstat/close (no SVC). Spoof: patch cryptid in the exe file (re-sign) or redirect argv[0]/file reads.

### Job 14 — main exe dylib count (C.C=21)  0x2b621cc (0x314)
- Same argv[0] read + parse as job12; counts load-command enum entries with raw tag 0xb or 0xc (= LC_LOAD_DYLIB and LC_LOAD_WEAK_DYLIB).
- Standoff2 exe: 20 x LC_LOAD_DYLIB + 1 x LC_LOAD_WEAK_DYLIB (Accelerate) = **21** (raw enum dump in base.log confirms 20x0xb + 1x0xc).
- Detects insert_dylib/optool-style injection (each added LC_LOAD_DYLIB -> 22+). Not Mach-O -> 0. Spoof: keep count 21 (replace an existing dylib cmd) or redirect reads.

### Job 13 — Frida server port probe (D.C)  0x2ba911c (0x3f8)
- Rust `TcpStream::connect_timeout(127.0.0.1:27042, 10 ms)`: `socket(AF_INET,SOCK_STREAM,0)`, `ioctl(FIOCLEX 0x20006601)`, `setsockopt(SOL_SOCKET,SO_NOSIGPIPE 0x1022)`,
  `ioctl(FIONBIO 0x8004667e,1)`, `connect` (sockaddr 0x0100007f/0x69a2) -> EINPROGRESS(36) -> `poll(POLLOUT, timeout from 0x989680 ns)` loop with mach_absolute_time,
  `getsockopt(SO_ERROR 0x1007)`, FIONBIO 0, close. All libc imports (no SVC, no hook checks).
- Msg: `strh 0x108` (tag 8, byte1=1) on successful connect, `strh 8` (byte1=0) on any error. Clean: false (ECONNREFUSED). frida-server on default port: true.
- Spoof surface: frida on non-default port, or connect() hook.

### Job 15 — csops CS flags (D.K=0xb00)  0x2ba9040 (0xdc)
- Direct SVC getpid (x16=20 @0x2ba9098) then direct SVC **csops (169)** @0x2ba90f0 `csops(pid, CS_OPS_STATUS=0, &u32, 4)`; error -> brk #1 (panic).
- D.K = raw flags. **0xb00 is an emulator artefact**: chomper's `_handle_sys_csops` returns `0x800|0x300` (CS_RESTRICT|CS_KILL|CS_HARD), no CS_VALID.
- Real device expectations: CS_VALID(0x1)|CS_HARD|CS_KILL|CS_ENFORCEMENT(0x1000)|CS_REQUIRE_LV(0x2000)|CS_ENTITLEMENTS_VALIDATED(0x4000)|CS_SIGNED(0x20000000)...;
  tells: CS_GET_TASK_ALLOW(0x4) (dev/sideload with get-task-allow), CS_DEBUGGED(0x10000000) (debugger attached / JB JIT/unsigned code),
  CS_VALID cleared (invalidated pages), CS_PLATFORM_BINARY etc. Exact App-Store baseline value not measured (needs real device).
- Spoof: raw SVC -> kernel-side only.

### Job 16 — sandbox write test (B.B)  0x2b7d584 (0x610)
- ThreadRng (ChaCha, seeded via getentropy) -> 16 chars from `[A-Za-z0-9]` (table @0x9eceb60); prefix decrypted 9-byte "/private/" (XOR key 0x0283149188 43bd44/0xb9 @0x2b7d74c).
- `open("/private/<rand16>", O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC (0x1000601), 0666)` (log: `/private/OWoK6LMYA9Tdf6MX`, EPERM in emu);
  `write(fd, "\x01\x02\x03", 3)` loop (@0x9ed0d7e), result=all written; `close`; `unlink`. libc imports, no SVC.
- B.B = 1 only if the sandbox allowed creating+writing a file in /private. Clean: false (EPERM). Sandbox-broken JB: true.

### Job 17 — P_TRACED (D.B)  0x2b9b914 (0xfc)
- Direct SVC getpid (20 @0x2b9b970), direct SVC sysctl (202 @0x2b9b9e0) mib `{1,14,1,pid}` (d0 const @0x93b07b0 = 0x0000000e00000001), oldlen 0x288 (kinfo_proc).
- D.B = `(ret==0) && (kp_proc.p_flag(+0x20) >> 11 & 1)` = P_TRACED. Clean false; debugger/ptrace-attached true. Raw SVC.

### Job 19 — environment variables (D.H[])  0x2bc4ec0 (0x24c)
- Iterates `*environ` (GOT 0xacd04e0 `_environ`), per entry: strlen, `String::from_utf8_lossy`, split on '=' (literal @0x9ed0d84), hash KEY with
  **FNV-1a-64 with non-standard offset basis 0x34713134b27e17be**, prime 0x100000001b3; if hash is in the main-supplied list -> push the **whole "KEY=VALUE"** string.
- Hash list (job input, 7 u64; 6 also in rodata @0x9ed9e80..0x9ed9eaf):
  | hash | key |
  |---|---|
  | 0xd9e96c0b4189f643 | DYLD_INSERT_LIBRARIES |
  | 0x940ce99698f5a4fd | _MSSafeMode |
  | 0xecd068a5e01e8a23 | JB_ROOT_PATH (Dopamine) |
  | 0xf85846ffa07aed29 | JB_SANDBOX_EXTENSIONS (Dopamine) |
  | 0xd11d46b179df4e11 | unresolved (not in 25.7 M token combinations or 3.3 M rootfs/Theos identifiers) |
  | 0xb188046e3a762eca | unresolved (same search) |
  | 0x4e2f2722124a9af4 | MSExitZero (Cydia Substrate) |
  (brute-forced: [A-Z0-9_]{1..6}, [a-z_]{1..7}, 369-token x3 / 123-token x4 combos — `fnv_env*.py`, `bf.c`, `bf_tok.c`.)
- Clean: D.H = []. Injected/JB env: D.H = ["DYLD_INSERT_LIBRARIES=/path/x.dylib", ...]. Emulated environ empty. Spoof: unsetenv before Warden runs.

### Job 23 — parent pid (D.A=1)  0x2b9ba10 (0xd630)
- 55 KB of inlined junk: builds a Vec of random strings (malloc 0x300, ~126 allocs) and drops it (emulated drop-list = 1 random 71-char string).
- Then direct SVC **getppid** (x16=39 @0x2ba8274) -> tag 0x14, i32. Clean (launched by launchd): 1. Launched under Xcode/debugserver/frida spawn: that parent's pid.

## SVC numbers used in this set (runtime-confirmed)
| site | x16 | syscall |
|---|---|---|
| 0x2b62594 (job9), 0x2b6f0dc (job11) | 33 | access |
| 0x2ba9098, 0x2b9b970, 0x2b7e4fc | 20 | getpid |
| 0x2ba90f0 | 169 | csops |
| 0x2b9b9e0, 0x2b7e55c | 202 | sysctl |
| 0x2b7e4b8, 0x2ba8274, 0x2b7ec34/... | 39 | getppid |
| 0x2b7ed44, ... (job10 crash blocks) | 41 | trap block (dup# reused, followed by sp pivot/udf) |
svc_numbers.json is wrong for 0x2b7e4b8 (335799210), 0x2b7e4fc (0), 0x2b7e55c (0) — emulator log shows getppid/getpid/sysctl.

## Open items
- 3 env-var hashes of job19 unresolved.
- Real-device baseline for D.K (csops) not measured.
- Job 10's exact string-decrypt helper outputs taken from runtime log (not offline-decrypted); job 16 "/private/" likewise.
