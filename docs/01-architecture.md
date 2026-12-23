# 01 — Architecture: entry points, job pool, obfuscation

Build: Standoff 2 iOS 1.2.0 (183190.2), `UnityFramework` arm64. All addresses are
virtual addresses of `UnityFramework` at image base 0 (file offset == VA for `__TEXT`).

## 1. Managed → native entry

| Layer | Symbol | Address | Notes |
|---|---|---|---|
| C# | `Axlebolt.Warden.IOS.Instance.Get()` | `0x398C8D8` | fingerprint (FP) |
| C# | `Axlebolt.Warden.IOS.Instance.Get(string arg, string nonce)` | `0x398C9C0` | challenge-response (CR) |
| C# extern | `___rdtsc` / `vceqzq_s8` / `vpmaxq_u8` | `0x398CADC` / `0x398CAE0` / `0x398CAE4` | P/Invoke stubs |
| native export | `____rdtsc` | `0x2cb1b70` | `b 0x2cb1bb4` |
| native export | `_vpmaxq_u8` | `0x2cb1b74` | `b 0x2cf3414` |
| native export | `_vceqzq_s8` | `0x2cb1b78` | `strlen`, zero first byte, `free` |
| Rust | `warden_fingerprint_main` | `0x2cb1bb4` | size `0x41860` |
| Rust | `warden_challenge_main` | `0x2cf3414` | size `0x3cce0` |

The C# side returns the UTF-8 bytes of the native string unchanged (`"native_empty"` if
empty); there is no managed encryption layer ([07](07-csharp-integration.md)).

The native module is the same code as the Warden 0.2.1 build shipped with game 0.38.0,
rebased by `+0x4A533C` (all 26 checked functions, sizes identical).

## 2. Job pool

```mermaid
flowchart LR
    MAIN["fingerprint_main / challenge_main<br/>(CFF, goldberg)"] -->|"warden_pool_submit 0x2b50848<br/>(flavor, chan, data, vtable)"| CH[("std mpmc channel")]
    CH --> W["pool worker<br/>rust_thread_start 0x2d429e0"]
    W -->|"vtable[3](data) → Msg via x8"| RES[("result channel")]
    RES -->|"warden_result_recv 0x2cb12c0"| JT["tag jump table 0x2cd5d54<br/>(table 0x9ece784)"]
    JT --> SLOTS["stack slots"] --> SER["serialize → wrap → AES → Base64"]
```

- **Submit:** `0x2b50848(flavor, chan, data, vtable)`; called only from the two mains
  (19 sites in FP, 7 in CR).
- **Job:** `vtable[3](data)` writes an enum `Msg` through `x8` (sret): tag byte at `+0`,
  payload from `+1`/`+4`/`+8`. On error a job sends tag `0x17` (empty) and the field
  stays at its zero value.
- **Receive:** `0x2cb12c0(out, rx)`; the main loops while the pending counter
  (`[x25+0x30]` in FP, `[x28+0x30]` in CR) is non-zero.
- **Vtables:** 26 × 32 bytes `{drop, size, align, call}` at `0xb39eb00`.

| idx | call | size | mode | report field | doc |
|---|---|---|---|---|---|
| 0–3 | `0x2b54a14` `0x2b549cc` `0x2b549e4` `0x2b549b4` | 0x18 | — | serde "expecting" helpers: `a sequence`, `a string`, `struct ReportRequest`, `struct DataContainer` | 03 |
| 4 | `0x2b7f374` | 0x1bd94 | FP | B.D (root mounts) | 05 |
| 5 | `0x2b6099c` | 0x1830 | FP, CR | C.D / CR.H (XXH3-64 of files) | 03 |
| 6 | `0x2beb690` | 0x1babc | CR | CR.B (`objc_getClass`) | 05 |
| 7 | `0x2be8ce0` | 0x18d4 | FP | D.J (`com.test.h5gg`) | 04 |
| 8 | `0x2c077f4` | 0x1be30 | CR | CR.C (`dlsym`+`dladdr`) | 05 |
| 9 | `0x2b624e0` | 0x118 | FP | C.A (`embedded.mobileprovision`) | 03 |
| 10 | `0x2b7db94` | 0x1138 | FP | B.C (`lstat` canary `/var`) | 03 |
| 11 | `0x2b625f8` | 0x1af8c | FP | B.A (`access` × 127, canary = bundle) | 03 |
| 12 | `0x2b606e4` | 0x2b8 | FP | C.B (`cryptid`) | 03 |
| 13 | `0x2ba911c` | 0x3f8 | FP | D.C (TCP 127.0.0.1:27042) | 03 |
| 14 | `0x2b621cc` | 0x314 | FP | C.C (LC_LOAD_DYLIB count) | 03 |
| 15 | `0x2ba9040` | 0xdc | FP | D.K (`csops` status) | 03 |
| 16 | `0x2b7d584` | 0x610 | FP | B.B (sandbox write probe) | 03 |
| 17 | `0x2b9b914` | 0xfc | FP | D.B (P_TRACED) | 03 |
| 18 | `0x2ba9514` | 0x1b910 | FP | D.I (5 functions, GOT vs dladdr, prologue words) | 05 |
| 19 | `0x2bc4ec0` | 0x24c | FP, CR | D.H / CR.D (environ, FNV-1a) | 03 |
| 20 | `0x2be3800` | 0x19f8 | FP | D.F (`com.saurik.substrated`) | 04 |
| 21 | `0x2be631c` | 0x18a0 | FP | D.G (`re.frida.Gadget`) | 04 |
| 22 | `0x2c5bb20` | 0x1e80c | FP, CR | D.D / CR.E (SHA-512 of bundle `__TEXT`) | 05 |
| 23 | `0x2b9ba10` | 0xd630 | FP | D.A (`getppid`) | 03 |
| 24 | `0x2bc510c` | 0x1d5d4 | FP, CR | D.E / CR.G (21-entry image blacklist) | 04 |
| 25 | `0x2c23e40` | 0x37648 | CR | CR.F (`TASK_EXTMOD_INFO` counters) | 06 |

FP submission order (recovered from the state machine): 14, 12, 9, 5, 20, 21, 7, 10, 16,
4, 19, 11, 17, 23, 15, 13, 24, 22, 18; then version string, time, receive loop,
serialization. The main thread performs no checks of its own besides building the paths
for jobs 5 and 11.

## 3. Obfuscation

- **Control flow:** the public Rust crate [`goldberg`](https://github.com/frank2/goldberg)
  0.1.0, `goldberg_stmts!` (source-level flattening of typed `let` statements). The state
  register (`w24` job loop, 27 states, dispatcher `0x2cce150–0x2cce4b0`; `w27` time /
  version / receive loop, 5 states, `0x2cd5bb4–0x2cd5c10`) is XOR-ed with a constant after
  each arm, so the order is fixed at compile time. Constants: [02 §5](02-fp-report-pipeline.md).
- **Strings:** `goldberg_string!` plus compiler folding into immediates; the blob pointer is
  hidden behind one of 307 small offset functions (`ptr + uxth(f(key))`, not part of
  goldberg). The static V1 pass recovers ~37 real plaintexts; the job-11 jailbreak path
  list (127 entries) is a keyed blob table that V1 does not cover and is decrypted by
  emulation (`data/maps/1.2.0-job11-paths.json`). Only 4 genuine decoys
  (`data/maps/1.2.0-strings.json`).
- **Integers / syscall numbers:** `goldberg_int!` style folding; every direct `svc #0`
  loads `x16 = *(u32 *)(rodata + uxth(helper(key)))`.
- **Direct syscalls:** 232 `svc #0` sites in `0x2b50000–0x2d45000`, all resolved
  (`data/maps/1.2.0-svc.json`):

| number | syscall | sites | role |
|---|---|---|---|
| 39 | `getppid` | 106 | anti-debug preamble, D.A, trap blocks |
| 41 | `dup` | 90 | decoy after the trap's `br x30`, never executed |
| 20 | `getpid` | 17 | P_TRACED / csops input |
| 202 | `sysctl` | 16 | `KERN_PROC_PID` P_TRACED |
| 33 | `access` | 2 | B.A paths, C.A provisioning profile |
| 169 | `csops` | 1 | D.K |

Resolution: unicorn on the block before each site (198), grouping by `(helper, key)`
which never conflicts (31 more), exact emulation for 3 sites; 54 sites cross-checked
against emulator traces, all consistent.
