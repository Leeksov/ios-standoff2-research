# Standoff 2 iOS anti-cheat (Warden): reverse engineering

Static and emulation-backed reverse engineering of **Warden**, the native Rust anti-cheat
of Standoff 2 (Axlebolt, `com.axlebolt.standoff2`) on iOS. The repository contains the
complete schema of the fingerprint report and how every field is produced, the report and
challenge crypto, the challenge-response protocol driven by the game server, the
anti-tamper machinery that crashes instead of reporting, the C# integration (who calls
Warden, when, and what goes to the backend), a full emulation bench that produces real
reports from the shipped binary, and a version-diff toolkit for new builds.

## Results

| Area | Result |
|---|---|
| Build | Standoff 2 iOS **1.2.0 (183190.2)**; Warden reports version `0.2.1`; native module identical to the 0.38.0-era Warden, rebased by `+0x4A533C` |
| Entry | `Instance.Get()` → `____rdtsc` → FP main `0x2cb1bb4`; `Instance.Get(arg, nonce)` → `_vpmaxq_u8` → CR main `0x2cf3414` |
| Engine | Rust, std thread pool: 22 jobs behind 26 vtables at `0xb39eb00`, results returned as tagged `Msg` enums (tags 1–21) — [01](docs/01-architecture.md) |
| Obfuscation | public crate `goldberg` 0.1.0 (CFF, encrypted strings, folded ints) + 307 offset helpers; ~165 strings, ~135 of them decoys; all 232 direct `svc` sites resolved — [01 §3](docs/01-architecture.md#3-obfuscation) |
| FP report | every key of `A`–`D` mapped to its job, tag, slot, serializer and encoding, each proven by mutation in the emulator — [02](docs/02-fp-report-pipeline.md) |
| Report crypto | `Base64(AES-256-CBC(PKCS7({"A": inner, "B": FNV1a64(inner)})))`, all in Rust; static key `REV32(@0x9ed9de0)`, static IV `@0x9ed9e70`; strings V1 stream cipher (keyless); u64 `ROR64(x ^ 0x23FE0D2357ECF7A2, 22)`; FNV basis `0x34713134B27E17BE` |
| Code hash (D.D) | SHA-512 of 15 `__TEXT` sections of every image inside the `.app`, digests sorted and re-hashed — reproduced byte-for-byte offline — [05](docs/05-jobs-large.md) |
| Data hash (C.D) | XXH3-64 (seed 0) of the whole `Data/data.unity3d` — reproduced — [03](docs/03-jobs-small.md) |
| Anti-tamper | prologue-hook check before API calls (91 sites), GOT-rebinding check via `TASK_DYLD_INFO`, `getppid`/P_TRACED/HW-breakpoint checks: all end in one of 90 crash traps (thread dies at PC 0), never in the report — [04](docs/04-detectors-anti-tamper.md) |
| Challenge-response | server sends five name lists (ObjC classes, symbols, env vars, image names, bundle files) in the same AES/FNV envelope; response adds one random byte; no keyed MAC — both directions are forgeable from the binary — [06](docs/06-challenge-response.md) |
| C# side | FP runs once at sign-in into `AppVerification.environment`; CR is a server-driven Bolt Relay session (`provider "warden"`, match/round triggers, 1-min ping); `AppVerification` is otherwise near-empty (no RSA, `apkHash="_none"`) — [07](docs/07-csharp-integration.md) |
| Emulation | chomper bench produces real FP and CR reports from the shipped binary — [09](docs/09-emulation.md) |
| Diff toolkit | per-build JSON without IDA + Markdown diff between builds — [tools/diff](tools/diff/README.md) |

## Overview

```mermaid
flowchart TB
    subgraph CS["C# (IL2CPP)"]
        AUTH["sign-in: AppCheck fetch<br/>→ AppVerification.environment"]
        RELAY["Bolt Relay, provider 'warden'<br/>token → nonce, features → arg"]
        INST["Axlebolt.Warden.IOS.Instance<br/>Get() 0x398C8D8 · Get(arg,nonce) 0x398C9C0"]
        AUTH --> INST
        RELAY --> INST
    end
    INST -->|"____rdtsc"| FP["FP main 0x2cb1bb4<br/>goldberg CFF"]
    INST -->|"_vpmaxq_u8"| CR["CR main 0x2cf3414<br/>parse challenge"]
    FP -->|"submit 0x2b50848"| POOL[["thread pool<br/>22 jobs"]]
    CR -->|"submit"| POOL
    POOL -->|"Msg{tag}"| RECV["recv 0x2cb12c0<br/>tag → slot"]
    RECV --> SER["JSON A..D<br/>V1 strings · obf u64"]
    SER --> ENV["{A: inner, B: FNV1a64}<br/>AES-256-CBC · Base64"]
    ENV --> INST
    POOL -.->|"hook / debugger / rebinding"| TRAP["90 crash traps<br/>br x30 → PC 0"]
```

## Target

| Item | Value |
|---|---|
| App | Standoff 2, `com.axlebolt.standoff2`, iOS, version 1.2.0 (build 183190.2), MinimumOSVersion 15.0 |
| Binary | `Frameworks/UnityFramework.framework/UnityFramework`, Mach-O arm64 dylib, image base 0 |
| Warden | Rust native module inside `UnityFramework`, report version string `0.2.1` |

| File | SHA-256 |
|---|---|
| `UnityFramework` | `0b5c41b8c815e6869373d4bf977b410c88497186f645a9d5f9197d56796f06ef` |
| `Standoff2` (main executable, decrypted) | `69e522191076ee7d48477a3e58aa75539a03c896f1cf466b0da5dbf95c60bf0e` |
| `Data/data.unity3d` | `2d8da11299e1582daf6f75e92c3f48aab787a2128ebf9729b19eac530c5bf2ba` |
| `Data/Managed/Metadata/global-metadata.dat` | `c01fff01a2dc4bd877f9da93d3b3f6f8dd980b891cdacb6e21e8760bdb718992` |

All addresses in `docs/` and `data/` are `UnityFramework` VAs for this build. Per-build
constants live in `data/build/<tag>.json`; other builds are handled by `tools/diff/`.

## Main findings

- Warden is a single Rust module with two exported entry points and a std thread pool.
  The mains only schedule jobs, collect tagged results and serialize; all collection and
  detection happens in 22 jobs. See [01](docs/01-architecture.md).
- The fingerprint report has four groups (`A` header, `B` filesystem, `C` package
  integrity, `D` runtime) and every key is always present. Several fields are canaries:
  on a clean device `B.A` is the app bundle path and `B.C` is `"/var"`; hiding files by
  making `access` / `lstat` fail empties them, which is itself a signal. See
  [02](docs/02-fp-report-pipeline.md), [03](docs/03-jobs-small.md).
- Encryption is done in Rust, not in C#: the managed side passes the bytes through
  unchanged. Key and IV are static, so the first ciphertext block of every fingerprint
  report is identical; the only per-request variation is the timestamp `A.A` and the
  collected data. See [02 §3](docs/02-fp-report-pipeline.md).
- Detections that would reveal tampering with Warden itself never reach the report: a
  hooked prologue (`LDR/ADRP/MOVZ…+BR`, `BRK`), a rebound import (shared-cache base above
  the API pointer), a non-1 parent PID, P_TRACED or an enabled hardware breakpoint send
  the worker into one of 90 traps that sleep one second, clobber registers, pivot the
  stack and branch to address 0. See [04](docs/04-detectors-anti-tamper.md).
- Raw syscalls (`access`, `getppid`, `sysctl`, `csops`) make libc hooks useless for jobs 9,
  11, 15, 17 and 23; jobs 13 and 16 and the file reads in 5, 12, 14 use plain libc. See
  [03](docs/03-jobs-small.md).
- `D.D.A` hashes the code of every image inside the `.app` (main executable, all
  frameworks, and any dylib injected into the bundle); `C.C` counts `LC_LOAD_DYLIB`
  commands in the main executable (21 for this build); `C.B` is the FairPlay `cryptid`.
  See [03](docs/03-jobs-small.md), [05](docs/05-jobs-large.md).
- The challenge from the server is a `ReportRequest` with five lists; the client probes
  exactly what is asked (`objc_getClass`, `dlsym`, environment, image names, file hashes)
  and also returns `D.D` and the `TASK_EXTMOD_INFO` counters (external
  `task_for_pid` / thread creation / `thread_set_state`). A malformed challenge crashes the
  game through `unwrap`. See [06](docs/06-challenge-response.md).
- Fingerprint runs once per sign-in; challenge-response runs on session open, match and
  round boundaries and every minute. The backend-side verdicts surface as auth restriction
  codes (`invalid_app_snapshot`, `forbidden_app`, `virtual_environment_detected`, `root`, …)
  and ban push events. See [07](docs/07-csharp-integration.md).

## Fingerprint report

| Field | Job (tag) | Meaning | Clean device |
|---|---|---|---|
| A.A | main | unix time, seconds | now |
| A.B | main | Warden version | `0.2.1` |
| A.C | main | nonce (CR only) | `""` |
| B.A | 11 (16) | first existing of 127 jailbreak paths, raw `access`; last entry is the bundle (canary) | bundle path |
| B.B | 16 (14) | write probe `/private/<16 random>` (sandbox escape) | `false` |
| B.C | 10 (15) | first symlink/file of `/Applications`, 6 × `/var/stash/…`, `/var` (canary) | `"/var"` |
| B.D[] | 4 (18) | root mounts from `getfsstat`: `{f_mntfromname, f_fstypename}` | sealed root |
| C.A | 9 (17) | `embedded.mobileprovision` present (sideload / re-sign) | `false` |
| C.B | 12 (3) | `cryptid` of the main executable | 1 |
| C.C | 14 (2) | `LC_LOAD_DYLIB` count of the main executable | 21 |
| C.D[] | 5 (4) | `{path, XXH3-64}` of `Data/data.unity3d` | per-build hash |
| D.A | 23 (20) | `getppid()` (raw svc) | 1 |
| D.B | 17 (19) | P_TRACED via `sysctl` | `false` |
| D.C | 13 (8) | TCP connect `127.0.0.1:27042` (frida-server) | `false` |
| D.D | 22 (10) | SHA-512 of bundle code + image counts (dyld name walk, `_dyld_image_count`) | per-build hash, equal counts |
| D.E | 24 (9) | first image path containing (case-insensitive) one of 21 blacklist entries; counters N×index / N×count | `""`, equal counters |
| D.F | 20 (5) | image whose `__cstring` contains `com.saurik.substrated` | `""`, equal counters |
| D.G | 21 (6) | `re.frida.Gadget` | `""`, equal counters |
| D.H[] | 19 (1) | `KEY=VALUE` of env vars whose FNV hash is listed (`DYLD_INSERT_LIBRARIES`, `_MSSafeMode`, `MSExitZero`, `JB_ROOT_PATH`, `JB_SANDBOX_EXTENSIONS`, +2) | `[]` |
| D.I | 18 (11) | `A[]`: `open`, `task_info`, `dlsym`, `dladdr`, `_dyld_get_image_name` — GOT address, `dladdr` address, image, first two instruction words; `B`: dyld shared cache base (`sharedCacheBaseAddress`) | C == D, stock prologues |
| D.J | 7 (7) | `com.test.h5gg` | `""`, equal counters |
| D.K | 15 (21) | `csops(pid, CS_OPS_STATUS)` flags, raw | ≈ `0x20007301` expected (debugger ≈ `0x30007005`) — [08 §5](docs/08-static-closeout.md) |

## Layout

```
docs/       write-up: status, architecture, report, jobs, anti-tamper, CR, C#, emulation; index in docs/README.md
tools/      emu/ (chomper bench)  report/  cr/  hash/  svc/  strings/  diff/  common/
data/       build/<tag>.json (per-build constants)  maps/<tag>-*.json (jobs, funcs, svc, strings, anti-tamper, CFF order)
            reports/ (decoded emulated report, raw job messages)
```

## Usage

```bash
python3 -m pip install -r requirements.txt
```

```bash
# per-build constants without IDA, and a diff against the reference build
python3 tools/diff/extract.py --ipa <Standoff2.ipa> --tag <ver>
python3 tools/diff/diff.py 1.2.0 <ver> -o docs/NN-version-diff-1.2.0-vs-<ver>.md
python3 tools/diff/selftest.py --framework <UnityFramework> --app <Standoff2.app> [--emu]

# run Warden in the emulator and decode the report
python3 tools/emu/warden_emu.py fp --framework <UnityFramework> --app <Standoff2.app> --out <dir>
python3 tools/report/decode.py --framework <UnityFramework> <dir>/fp_out.txt

# challenge-response: build a challenge, run it, decode the answer
python3 tools/cr/make_challenge.py --framework <UnityFramework> mk '{"A":["UIView"],"B":["open"],"C":[],"D":["UnityFramework"],"E":["Info.plist"]}'
python3 tools/emu/warden_emu.py cr --framework <UnityFramework> --app <Standoff2.app> --arg <challenge> --nonce 12345

# code hash D.D.A over a whole .app, data hash C.D
python3 tools/hash/dd_hash.py --app <Standoff2.app>
python3 tools/hash/xxh3_files.py --app <Standoff2.app> Data/data.unity3d
```

Commands, inputs and outputs of every tool: [tools/README.md](tools/README.md). The
emulation bench needs an iOS rootfs for chomper; the IPA, `UnityFramework`, the IL2CPP
dump and IDA databases are not included.

## Documentation

Index and reading order: [docs/README.md](docs/README.md).

| # | Chapter |
|---|---|
| 00 | [Status and coverage](docs/00-status.md) |
| 01 | [Architecture: entry points, job pool, obfuscation, syscalls](docs/01-architecture.md) |
| 02 | [Fingerprint main: field map, crypto pipeline, strings, control flow](docs/02-fp-report-pipeline.md) |
| 03 | [Small jobs: filesystem, package, process checks](docs/03-jobs-small.md) |
| 04 | [Detector jobs and anti-tamper: string scans, blacklist, prologue checks, traps](docs/04-detectors-anti-tamper.md) |
| 05 | [Large jobs: mounts, code hash, hooked-function table, CR probes](docs/05-jobs-large.md) |
| 06 | [Challenge-response protocol](docs/06-challenge-response.md) |
| 07 | [C# integration: callers, AppVerification, Relay, DeviceCheck](docs/07-csharp-integration.md) |
| 08 | [Static close-out of remaining questions](docs/08-static-closeout.md) |
| 09 | [Emulation bench](docs/09-emulation.md) |
| 10 | [Version diff (generated sample)](docs/10-version-diff-sample.md) |

## Open questions

What static analysis cannot settle (details in [00](docs/00-status.md)):

- real `csops` flags (`D.K`) and `TASK_EXTMOD_INFO` counters (CR `F`) on a clean
  App Store device;
- the lists the server actually sends in challenges (needs a capture);
- two of the seven environment hashes of job 19 (`0xd11d46b179df4e11`,
  `0xb188046e3a762eca`) — not in 25.7 M token combinations nor in 3.3 M identifiers from
  an iOS rootfs and Theos.

## Disclaimer

Independent security research for educational and defensive purposes. Not affiliated
with Axlebolt. No cheats or bypasses are provided. No IPA, Mach-O binaries, IL2CPP dumps
or IDA databases are committed. Code is under the MIT license (see [LICENSE](LICENSE)).
