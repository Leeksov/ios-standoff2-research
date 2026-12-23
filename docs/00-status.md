# 00 — Status & coverage

Single-page map of what is known, what is proven, and what is still open.
Build analysed: **Standoff 2 iOS 1.2.0 (183190.2)**, Warden `0.2.1`.

Evidence levels: **reproduced** = recomputed offline from the files byte-for-byte;
**verified** = confirmed in the emulator by mutation (marker values, forced checks);
**static** = read from code only.

## Coverage per area

| area | status | evidence |
|---|---|---|
| Entry points (C# → exports → mains) | ✅ verified | [01 §1](01-architecture.md#1-managed--native-entry); FP and CR mains run in the emulator |
| Relation to the 0.38.0-era Warden | ✅ verified | identical code rebased `+0x4A533C`; 26 functions matched with equal sizes |
| Job pool, vtables, Msg / recv protocol | ✅ verified | [01 §2](01-architecture.md#2-job-pool); continuation-style pool emulation ([09](09-emulation.md)) |
| FP field map (every key of A–D) | ✅ verified | marker run + forced checks ([02 §1](02-fp-report-pipeline.md), [03](03-jobs-small.md)) |
| Report crypto (wrap, FNV, AES-CBC, Base64, V1, u64) | ✅ reproduced | emulated report decrypted and re-encrypted offline ([02 §3](02-fp-report-pipeline.md)) |
| D.D.A code hash | ✅ reproduced | `tools/hash` recomputes the emulated value ([05](05-jobs-large.md)) |
| C.D data hash (XXH3-64) | ✅ reproduced | equals the emulated value for `data.unity3d` ([03](03-jobs-small.md)) |
| C.C / C.B (main executable) | ✅ verified | 21 `LC_LOAD_DYLIB` (20 + 1 weak); `cryptid` |
| B.A / B.C canaries, B.B, C.A | ✅ verified | forced `access` / `lstat` results ([03](03-jobs-small.md)) |
| B.D root mounts | ✅ verified | fake mount table ([05](05-jobs-large.md)) |
| D.A, D.B, D.C, D.K | ✅ verified (D.K value: static) | `getppid`, P_TRACED, port 27042, `csops` raw flags ([03](03-jobs-small.md), [08 §5](08-static-closeout.md)) |
| D.E / D.F / D.G / D.J scans | ✅ verified | planted needles / blacklisted image names ([04](04-detectors-anti-tamper.md), [08 §2](08-static-closeout.md)) |
| D.H environment hashes | ✅ 5 / 7 names | `DYLD_INSERT_LIBRARIES`, `_MSSafeMode`, `MSExitZero`, `JB_ROOT_PATH`, `JB_SANDBOX_EXTENSIONS` |
| D.I hooked-function table, D.I.B | ✅ verified | inline-hook words and `sharedCacheBaseAddress` patched through ([05](05-jobs-large.md), [08 §1](08-static-closeout.md)) |
| Prologue-hook check, GOT-rebinding check | ✅ verified | patched `getsectiondata` → crash at PC 0 ([04 §4](04-detectors-anti-tamper.md)) |
| Debugger checks (HW breakpoints, P_TRACED, ppid) | ✅ verified (HW bp) / static (ppid, P_TRACED) | injected `BCR0.E=1` → crash |
| 90 crash traps | ✅ static | common shape, `x30 = *(0x94394e0) = 0`, 1 s sleep, no abort / exit / kill ([08 §4](08-static-closeout.md)) |
| Direct syscalls | ✅ 232 / 232 | `data/maps/1.2.0-svc.json` ([01 §3](01-architecture.md#3-obfuscation)) |
| Strings | ✅ all decoded | 37 real via static V1; the job-11 keyed path table (127 jailbreak paths) via emulation (`data/maps/1.2.0-job11-paths.json`); 4 genuine decoys ([02 §4](02-fp-report-pipeline.md)) |
| Control flow (goldberg CFF) | ✅ static | state constants and job order ([02 §5](02-fp-report-pipeline.md)) |
| Challenge format and client actions | ✅ verified | ~25 crafted challenges ([06](06-challenge-response.md)) |
| Response format | ✅ reproduced | decoded and re-encoded offline |
| Job 25 (`TASK_EXTMOD_INFO`) | ✅ verified | injected counters ([06 §3](06-challenge-response.md)) |
| CR jobs 6 / 8 first-hit behaviour | ✅ verified | [08 §3](08-static-closeout.md) |
| C# callers, triggers, AppVerification | ✅ static | IL2CPP dump + decrypted per-assembly string literals ([07](07-csharp-integration.md)) |

## Corrections to earlier public notes (0.38.0)

| Earlier claim | This build |
|---|---|
| AES is applied in C# | AES-CBC and Base64 are in Rust; C# passes the bytes through |
| A.A is a monotonic counter | unix time in seconds |
| D.A is a global flag / hash | `getppid()` |
| D.B is the jailbreak file check, D.C the debugger | D.B is P_TRACED, D.C is the Frida port probe |
| D.K is a SHA-512 / final checksum | raw `csops` status flags |
| C.C is 21 check groups / a dylib count | `LC_LOAD_DYLIB` count of the main executable |
| C.D.B is a SHA-256 / SHA-512 of `data.unity3d` | XXH3-64 (seed 0) of the whole file |
| D.D.A hashes 10 sections incl. `__data` / `__const` | 15 `__TEXT` sections by 10 prefixes, every image in the bundle |
| 280+ encrypted blobs | 37 real strings + the 127-entry job-11 keyed path table (decrypted by emulation, not static V1); 4 decoys; the rest are syscall-number and pointer tables |
| dynamic per-request V1 keys | V1 is keyless and deterministic |
| ppid == 100 developer backdoor | does not exist; every non-1 ppid crashes |
| 250-entry dylib blacklist | 21 entries |
| fixed hook list (sysctl, task_threads, …) | D.I covers open, task_info, dlsym, dladdr, `_dyld_get_image_name` |
| C# class map (Short / Full scan, AntiCheatManager) | older build; 1.2.0 uses `_Services.AppCheck` and `_Services.Integrity` |
| CR JSON parser at `sub_2DEE07C` | serde_json inlined in the CR main |

## Open questions (ordered)

1. Real `csops` flags (D.K) and `TASK_EXTMOD_INFO` counters on a clean App Store device —
   needs one capture. Expected values: [08 §5](08-static-closeout.md).
2. The lists the server sends in challenges (`data1`–`data6`) — needs a traffic capture;
   the format is known ([06](06-challenge-response.md)).
3. Two environment hashes of job 19: `0xd11d46b179df4e11`, `0xb188046e3a762eca` (25.7 M
   token combinations and 3.3 M identifiers from an iOS rootfs and Theos tried).

Everything else answerable from the binary is closed.
