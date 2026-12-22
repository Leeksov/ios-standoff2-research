# 09 — Emulation bench (chomper + unicorn)

Both mains run end to end in [chomper](https://github.com/sledgeh4w/chomper) with an iOS
rootfs: the fingerprint report comes out in ~14 s after a ~60 s load; challenge-response
cases take a few seconds each after one load. The bench is what proved the field map
(every job output was replaced by a marker value and traced into the decoded JSON).

Entry: `tools/emu/` (see [tools/README](../tools/README.md)). Inputs: `UnityFramework`,
the `.app` directory (main executable, `Info.plist`, `Data/data.unity3d`), an iOS rootfs.

```mermaid
flowchart LR
    CALL["call ____rdtsc / _vpmaxq_u8"] --> MAIN["Warden main (real code)"]
    MAIN -->|"submit 0x2b50848"| HS["hook: PC = vtable[3]<br/>x8 = msg buf, LR = trampoline"]
    HS --> JOB["job (real code)"]
    JOB -->|"ret"| TR["trampoline hook:<br/>queue Msg, return to main"]
    TR --> MAIN
    MAIN -->|"recv 0x2cb12c0"| HR["hook: pop queue /<br/>tag 0x17 + counter = 0"]
    HR --> MAIN
    JOB -.-> MODELS["Python models:<br/>tlv_get_addr · realpath · dyld image API<br/>TASK_DYLD_INFO / EXTMOD_INFO<br/>task_threads · thread_get_state · memmem"]
    MAIN --> OUT["Base64 report → decode"]
```

## What had to be modelled

| Problem | Symptom | Fix |
|---|---|---|
| Unity / ObjC initialisers | crash during load | load `UnityFramework` with `exec_init_array=False`, `exec_objc_init=False`; Warden needs neither |
| Rust threads | chomper ignores `bsdthread_create`; pool workers never run | do not run threads; hook `warden_pool_submit 0x2b50848` and run the job in **continuation style**: set `x0=data`, `x8=msg buffer`, `LR=trampoline`, `PC=vtable[3]`; the trampoline queues the message and returns to the caller. A nested `emu_start` inside a hook corrupts the outer run (`UC_ERR_MAP`) and is avoided |
| Result channel | main blocks in `recv` | hook `warden_result_recv 0x2cb12c0`: pop a queued message; when empty, zero the pending counter (`[x25+0x30]` FP, `[x28+0x30]` CR) and return tag `0x17` |
| Thread-local storage | `tlv_get_addr` in libdyld aborts (dyld TLV keys not initialised) | implement `tlv_get_addr` in Python: one TLS block per emulated thread from the `__thread_data` / `__thread_bss` template |
| `realpath` | `getattrlist` unsupported → Rust `unwrap` → `brk #1` | hook `_realpath$DARWIN_EXTSN` stub `0x8f64518`, normalise and prefix `/private` |
| Main executable | chomper forwards the executable path to `UnityFramework` (213 MB → `malloc` failure in job 14) | load the real `Standoff2` as a module and map its path |
| dyld image API | chomper's `_dyld_get_image_header` returns the last module for every index → job 20 scans the same `__cstring` forever | replace `_dyld_image_count`, `_dyld_get_image_header`, `_dyld_get_image_name`, `_dyld_get_image_vmaddr_slide` with one consistent image list (`Standoff2`, system libraries, `UnityFramework`) |
| `task_info(TASK_DYLD_INFO)` | unhandled → panic in job 20 | build a `dyld_all_image_infos` (version 17) from the same image list and answer the MIG message |
| `task_info(TASK_EXTMOD_INFO)` (CR job 25) | unhandled | answer flavor 19 |
| `task_threads` / `thread_get_state` | garbage thread count → endless loop | return one thread; zeroed `ARM_DEBUG_STATE64` |
| `__cstring` scans | byte-by-byte `memmem` over every image is minutes in unicorn | hook the loop head (job 20 `0x2be43c4`, same pattern in 21 / 7) and search in Python |
| `environ` | chomper's environment is not visible through `UnityFramework`'s `_environ` | write a test environment into the GOT target for job 19 |

## Known emulator artefacts (not real device values)

| Field | Emulated | Why |
|---|---|---|
| D.K | `0xb00` | chomper's `csops` handler always returns `0x800 \| 0x300` |
| B.A / B.C | `""` | rootfs has no bundle canary / `/var` symlink; forcing the file checks gives the bundle path and `"/var"` ([03](03-jobs-small.md)) |
| B.D | `[]` | chomper `getfsstat` returns 0 entries |
| C.B | 0 | the analysed IPA is decrypted (`cryptid 0`); App Store builds report 1 |
| D.D.A | `605ECB78…` (`Standoff2` + `UnityFramework` only) | only these two images were loaded; a device hashes every bundle image — over the full IPA (56 framework binaries) `tools/hash/dd_hash.py` gives `8005A264…` |
| CR.C address | low emulator address | ASLR address on a device |
