# Data

Machine-readable results. Addresses are `UnityFramework` VAs (image base 0) of the build
named by the tag.

| Path | Contents |
|---|---|
| `build/<tag>.json` | per-build constants written by `tools/diff/extract.py`: app / framework hashes and version, exports → mains, Warden range, pool (`submit`, `recv`), delta to the 0.38.0-era reference, 26 job vtables, per-job inputs / tags / slots, recv jump tables (FP and CR, pending-counter register), crypto (AES key / IV location, V1 constants, u64 mask, FNV basis), imports, anti-tamper summary, emulator hook addresses, syscall summary, Warden version string, strings summary, job-24 blacklist. Read by `tools/emu/warden_emu.py` (selected by the framework's SHA-256) and `tools/diff/diff.py` |
| `maps/<tag>-jobs.json` | job vtables with role, report field and tag ([01 §2](../docs/01-architecture.md#2-job-pool)); recv tag → slot tables |
| `maps/<tag>-funcs.json` | every function of the Warden range: address, size, masked-bytes hash, callees; used for cross-build matching |
| `maps/<tag>-svc.json` | all `svc #0` sites: block, helper, key, static / emulated number, final syscall name ([01 §3](../docs/01-architecture.md#3-obfuscation)) |
| `maps/<tag>-job11-paths.json` | job 11 `Vec<String>` of 127 jailbreak/tweak/Frida paths, captured from the genuine Rust decode in emulation (the keyed blob table that the static strings pass cannot decode) ([03 job 11](../docs/03-jobs-small.md)) |
| `maps/<tag>-strings.json` | every string use site (helper, blob, length, plaintext, decoy flag) and the unique-string summary; 7 sites of 1.2.0 were corrected by hand ([08 §6](../docs/08-static-closeout.md)) |
| `maps/<tag>-antitamper.json` | the 90 crash traps and 91 inline-hook check sites ([04](../docs/04-detectors-anti-tamper.md)) |
| `maps/<tag>-cff-order.txt` | goldberg state constants of the FP main and the recovered job order ([02 §5](../docs/02-fp-report-pipeline.md)) |
| `reports/<tag>-fp-emulated.json` | fingerprint report produced by the emulation bench, decrypted and decoded |
| `reports/<tag>-fp-job-messages.txt` | raw job → tag → message bytes of the same run |

Builds with data in this directory:

| Tag | App version | Files |
|---|---|---|
| `1.2.0` | Standoff 2 iOS 1.2.0 (183190.2) | `build/1.2.0.json`, `maps/1.2.0-*`, `reports/1.2.0-*` |

New builds: `python3 tools/diff/extract.py --ipa <ipa> --tag <ver>`, then
`python3 tools/diff/diff.py 1.2.0 <ver>` ([tools/diff](../tools/diff/README.md)).
