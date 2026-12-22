# Documentation

Write-up of Warden in Standoff 2 iOS 1.2.0. Chapter numbers are stable identifiers:
the docs and the files in `data/` cite them as `docs/NN §x`.

## Reading order

| # | Chapter | Contents |
|---|---|---|
| 00 | [Status and coverage](00-status.md) | coverage matrix per area, corrections to earlier public notes, open questions |
| 01 | [Architecture](01-architecture.md) | C# → native entry, exports, thread pool (submit / Msg / recv), 26 job vtables with report fields, goldberg obfuscation, 232 direct syscalls |
| 02 | [Fingerprint main](02-fp-report-pipeline.md) | tag → slot → JSON key map with serializers, A.A / A.C, `{"A","B"}` wrapper with FNV-1a, AES-256-CBC + Base64 in Rust, V1 / u64 encodings, string blobs and decoys, control-flow order |
| 03 | [Small jobs](03-jobs-small.md) | jobs 5, 9–17, 19, 23: XXH3 data hash, provisioning profile, `lstat` / `access` canaries, `cryptid`, LC_LOAD_DYLIB count, Frida port, `csops`, sandbox probe, P_TRACED, environment hashes, `getppid` |
| 04 | [Detectors and anti-tamper](04-detectors-anti-tamper.md) | jobs 7, 20, 21, 24 (`__cstring` scans, image blacklist), prologue-hook check, GOT-rebinding check, debugger checks, the 90 crash traps |
| 05 | [Large jobs](05-jobs-large.md) | job 4 mounts, job 22 code hash (reproduced), job 18 hooked-function table, CR jobs 6 / 8 |
| 06 | [Challenge-response](06-challenge-response.md) | challenge format (`DataContainer` / `ReportRequest`), per-list client actions, response format, job 25, CR in the emulator |
| 07 | [C# integration](07-csharp-integration.md) | AppCheck / Integrity services, sign-in path, Bolt Relay session and triggers, `AppVerification` field by field, DeviceCheck, restriction codes, ban events |
| 08 | [Static close-out](08-static-closeout.md) | D.I.B, job 24 matching rule, CR first-hit behaviour, anti-debug preamble outcome, expected `csops` flags, remaining strings |
| 09 | [Emulation bench](09-emulation.md) | what chomper needed (threads, TLV, dyld, mach), known emulator artefacts |
| 10 | [Version diff (generated)](10-version-diff-sample.md) | output of `tools/diff/diff.py`; regenerate for every new build |

Start with 00, then 01 and 02 for the structure of the report; 03–05 explain each
field; 06 and 07 cover the server-driven side.

```mermaid
flowchart LR
    D01["01 architecture"] --> D02["02 FP main"]
    D02 --> D03["03 small jobs"]
    D02 --> D04["04 detectors / anti-tamper"]
    D02 --> D05["05 large jobs"]
    D01 --> D06["06 challenge-response"]
    D07["07 C# integration"] --> D01
    D09["09 emulation"] -.-> D02 & D03 & D04 & D05 & D06
```
