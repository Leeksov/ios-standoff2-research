# Tools

Offline tooling for the Warden module inside `UnityFramework`. Nothing here needs a device
or IDA: Mach-O parsing, capstone and Unicorn cover the static side, chomper (Unicorn plus an
iOS userland from a rootfs) runs the real fingerprint and challenge-response paths. Install the
Python dependencies with `python3 -m pip install -r requirements.txt` from the repository root,
and run every command from there. Binaries are passed as arguments and are never written into
the repository.

| Path | What it does |
|---|---|
| [`common/`](common) | shared code: `macho.py` (segments, sections, symtab, stubs, chained fixups, `__unwind_info` runs), `arm.py` (capstone wrapper, bit-level decoders, masked function hashes; `python3 tools/common/arm.py --framework UF <addr\|symbol> [n]` disassembles), `warden.py` (exports → mains, module bounds), `anchors.py` (pool, vtables, recv tables, needle scans, traps, hook checks, TLV), `wcrypto.py` (AES key/IV located in the binary, V1, u64 obfuscation, FNV-1a, report wrap/unwrap), `uemu.py` (small Unicorn machine for code slices) |
| [`report/`](report) | `decode.py`: FP report or CR response (base64) → JSON, V1 strings and u64 decoded, optional field names from `schema_fp.json` / `schema_cr.json`, `--diff` of two reports |
| [`cr/`](cr) | `make_challenge.py`: build a challenge `arg` from a ReportRequest (`mk`), open a challenge (`open`), decode a response (`dec`) |
| [`emu/`](emu) | `warden_emu.py`: chomper bench, modes `fp`, `cr`, `crm` (many challenges in one emulator); every Warden address comes from `data/build/<tag>.json`; `cases_example.json` |
| [`hash/`](hash) | `dd_hash.py`: D.D.A / CR E.A code hash over all bundle images; `xxh3_files.py`: C.D / CR H file hashes |
| [`svc/`](svc) | `svc_scan.py`: every `svc #0` in the module and its syscall number (Unicorn from the block, wider windows, branch sources, far-defined keys, helper+key grouping; `--dyn` merges emulator observations, `--compare` checks a reference table) |
| [`strings/`](strings) | `strdec.py`: bulk decryptor for the goldberg-style XOR strings behind the 307 pointer-obfuscation helpers, plus the malloc-site pass; separates the random-alnum decoys |
| [`diff/`](diff/README.md) | version-diff toolkit: `fetch.py` (files from an `.ipa`), `extract.py` (per-build JSON without IDA), `dump_anchors.py` (quick anchor dump), `diff.py` (Markdown build diff), `selftest.py` (regression against 1.2.0), `catalog.json` (job roles) |

```mermaid
flowchart LR
    IPA(["Standoff2.ipa"]) -->|diff/fetch.py| APP["Standoff2.app<br/>Info.plist · Standoff2 ·<br/>UnityFramework · data.unity3d"]
    APP -->|diff/extract.py| BJ[("data/build/tag.json")]
    APP -->|diff/extract.py| MJ[("data/maps/tag-funcs / jobs /<br/>strings / svc / antitamper.json")]
    BJ -->|"addresses, constants"| EMU["emu/warden_emu.py<br/>fp · cr · crm"]
    APP --> EMU
    EMU --> OUT["fp_out.txt · cr_out.txt<br/>job24_blacklist.json · svc_dyn.txt"]
    OUT -->|report/decode.py| DEC["decoded report"]
    OUT -.->|"--blacklist / --dyn-svc"| BJ
    BJ --> DIFF["diff/diff.py A B"] --> MD["Markdown report"]
    APP -->|"hash/dd_hash.py<br/>hash/xxh3_files.py"| HASH["D.D.A · C.D"]
```

## Quick start (build 1.2.0)

```bash
python3 -m pip install -r requirements.txt

# files from the .ipa (outside the repository)
python3 tools/diff/fetch.py path/to/Standoff2.ipa -o /tmp/so2-1.2.0 --data --frameworks
APP=/tmp/so2-1.2.0/Payload/Standoff2.app
UF=$APP/Frameworks/UnityFramework.framework/UnityFramework

# per-build JSON (≈30 s) and the regression test (≈1 min with --emu)
python3 tools/diff/extract.py --framework $UF --app $APP --tag 1.2.0
python3 tools/diff/selftest.py --framework $UF --app $APP --emu

# real FP report from the shipped binary, then decode it
python3 tools/emu/warden_emu.py fp --framework $UF --app $APP --out /tmp/emu --dump-blacklist
python3 tools/report/decode.py --build data/build/1.2.0.json --annotate /tmp/emu/fp_out.txt

# challenge-response: build a challenge, run it, decode the answer
python3 tools/emu/warden_emu.py cr --framework $UF --app $APP --out /tmp/emu \
    --request '{"A":["UIView"],"B":["MSHookFunction","open"],"C":["DYLD_INSERT_LIBRARIES"],"D":["HookKit"],"E":["Info.plist"]}' \
    --nonce abc --env DYLD_INSERT_LIBRARIES=/usr/lib/TweakInject.dylib --extmod 0,0,0,0,0,0
python3 tools/cr/make_challenge.py --build data/build/1.2.0.json mk --lists A=UIView E=Info.plist

# hashes the server can compare against
python3 tools/hash/dd_hash.py --app $APP            # D.D.A over every bundle image
python3 tools/hash/xxh3_files.py --app $APP         # C.D (Data/data.unity3d)
```

## Emulator

`emu/warden_emu.py` loads `UnityFramework` and the main executable into chomper (needs an iOS
rootfs, default `~/rootfs/ios`), pretends the bundle lives at
`/private/var/containers/Bundle/Application/<UUID>/Standoff2.app` (`--bundle-path`) and maps
every file of `--app` there. It finds `data/build/<tag>.json` by the framework's SHA-256
(`--build` overrides) and takes all Warden addresses from it.

| Hook | Source in the build JSON | Why |
|---|---|---|
| dyld image API, `TASK_DYLD_INFO` | — | dyld state of the emulated process (app, system libraries, UnityFramework last) |
| TLV thunk | `emu.tlv` (`__thread_vars`, `__thread_data`) | Rust thread-locals |
| pool submit / recv, vtables | `pool`, `vtables`, `emu.recv_counters` | jobs run inline (continuation style), results queued as `Msg` enums; the pending counter register differs per main (`x25` FP, `x28` CR) |
| `realpath` | `emu.realpath_stub` | chomper has no realpath |
| `__cstring` needle loops | `emu.scans` | byte-wise unrolled compares are replaced by `bytes.find` with the same off-by-one |
| `task_threads`, `thread_get_state`, `vm_deallocate` | — | HW-breakpoint scan sees one clean thread |
| `TASK_EXTMOD_INFO` | `--extmod` | job `task_extmod` (CR F) |
| environ | `emu.environ_got`, role `environ_fnv` | chomper's environ is not visible through UnityFramework's `_environ` GOT; `--env NAME=VALUE` |
| `svc #0` sites | `maps/<tag>-svc.json` | `--svc-log` writes `svc_dyn.txt` for `svc/svc_scan.py --dyn` |
| `strlen` / `memcmp` during the blacklist job | role `image_blacklist` | `--dump-blacklist` finds the `Vec<String>` and writes `job24_blacklist.json` (feed it to `extract.py --blacklist`) |

Outputs (in `--out`): `fp_out.txt` / `cr_out.txt` (what the C# side receives), `*_report.json`
(decoded), `*_jobs.json` (job index, role, tag, raw message), `crm_results.json`. A run takes
about 20 s after the ≈10 s load. In `crm` each case is `[request, nonce]`; a request is a
ReportRequest object/JSON, `RAW:<base64 arg>` or `PT:<outer plaintext>` (to test malformed
envelopes — a bad challenge ends in `brk #1`, reported as an exception).

## Crypto helpers

`common/wcrypto.py` locates every constant by code shape, so a new build needs no edits:

| Constant | Located by | 1.2.0 |
|---|---|---|
| AES-256 key | key schedule `mov wN,#0xe; strb wN,[x0,#0xf0]` then two `ldr q` from one page; stored as LE words (REV32) | `REV32(@0x9ed9de0)` |
| AES IV | cipher call `adrp x1; add x1,#iv; …; mov w2,#0x10; adrp x3,<T-table>` | `@0x9ed9e70` |
| V1 | inlined loops `mov #init/#k1/#k2/#k3` then `eor`/`ubfx`+`orr` rotates | `0xA4 / 0x5F / 0xB0 / 0x29`, rotations 1, 3, 3, 7 |
| u64 obfuscation | 64-bit constant followed by `eor` and `ror #n` | `ROR64(x ^ 0x23FE0D2357ECF7A2, 22)` |
| FNV-1a 64 | `eor`/`mul` loop with prime `0x100000001b3`; the basis is the other constant | `0x34713134B27E17BE` |

`Params.unwrap()` strips the CR response's leading random byte (`len % 16 == 1`), decrypts,
removes PKCS#7, parses `{"A": inner, "B": FNV}` and checks the FNV.
