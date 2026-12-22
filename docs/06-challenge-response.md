# 06 — Challenge-response protocol

Everything below was verified in the emulator (chomper/unicorn) with the real UnityFramework.

```mermaid
sequenceDiagram
    participant S as Server (Bolt Relay)
    participant CS as C# Integrity service
    participant W as Warden CR main
    participant J as Jobs 5, 6, 8, 19, 22, 24, 25
    S->>CS: token → nonce (uint32 as string)
    S->>CS: features → data1..data6 (arg)
    CS->>W: _vpmaxq_u8(arg, nonce)
    W->>W: Base64 → AES-CBC → {"A","B"} → FNV check → ReportRequest{A..E}
    W->>J: A: objc_getClass · B: dlsym · C: env · D: images · E: files
    J-->>W: Msg tags 12, 13, 1, 9, 4, 10 + job 25
    W->>W: header {time, "0.2.1", nonce} + B..H, {"A","B"} wrap
    W-->>CS: Base64(rnd byte ‖ AES-CBC(...))
    CS->>S: feature(data) / status timed_out · sdk_error · no_sdk
```


## 1. C# side
`Instance.Get(string arg, string nonce)` 0x398C9C0 → async state machine MoveNext 0x398D1C4:
`Task.Run(() => vpmaxq_u8(arg, nonce))` → `Marshal.PtrToStringAnsi(ptr)` → `vceqzq_s8(ptr)` (wipe+free) →
`Encoding.GetBytes(string)` (if null/empty → a constant string from qword_BA2F8E8). So the `byte[]` returned to the game
is the **ASCII bytes of the base64 response string** (not decoded).

## 2. Challenge `arg` format (server → client)

```
arg = Base64_std_padded( AES-256-CBC( key = REV32(file[0x9ed9de0:+32]), iv = file[0x9ed9e70:+16],   # same key/IV as FP
                                       PKCS7( JSON DataContainer ) ) )
DataContainer  (serde "struct DataContainer")   = {"A": <String: JSON of ReportRequest>, "B": <u64> }
     B MUST equal FNV-1a-64(A bytes) with offset basis 0x34713134B27E17BE, prime 0x100000001B3   (check at 0x2d104c4)
ReportRequest  (serde "struct ReportRequest")   = {"A":[String], "B":[String], "C":[String], "D":[String], "E":[String]}
     all 5 fields required, each a sequence of strings (may be empty).
```
Pipeline in CR main: strlen/copy arg → `base64_decode_std` 0x2d31834 (std alphabet, `=` padding mandatory; url-safe or
unpadded → panic) → length must be non-zero multiple of 16 (else empty input → JSON EOF → panic) → inline AES-256 decrypt
(T-tables at 0x9ecfc64.., 0x2d0ef1c) → PKCS7 unpad (zero padding → panic at 0x2d11180) → serde_json (inlined in main
0x2d0f1xx–0x2d11xxx; helpers: Error::syntax 0x32f63f0, missing_field 0x32f5fb0, invalid_type 0x32f563c, invalid_length
0x32f6004, fix_position 0x32f5ebc, SeqAccess::next_element 0x2b59f40, Vec<String> visitor 0x2b5dxxx, str-escape 0x2d3cc4c,
utf8 check 0x2d33a78) → FNV check → second serde_json parse of A as ReportRequest.
Serde details verified: unknown fields ignored in both structs; struct may also be given as a JSON array
(`["<inner>", fnv]`, `[[..],[..],[..],[..],[..]]`); leading whitespace OK.
**Any failure is `unwrap()` → `brk #1` (0x2d11174/0x2d11180) = hard crash of the game process.**
NB: the earlier public notes' "JSON parser at sub_2DEE07C" refers to an older build; delta-translated 0x2DEE07C+0x4A533C is unrelated.
In this build serde_json is fully inlined in the CR main.

`nonce`: any C string; `strlen` + `str::from_utf8().unwrap()` (0x2d11e98/0x2d11ea8) — must be valid UTF-8 (empty OK).
It is not used for crypto, only echoed (V1-encoded) in the report header.

## 3. What each challenge list makes the client do (field → job → report field)

Main submits 7 jobs (0x2d11c24..0x2d11dec), then drains them via `warden_result_recv` (0x2d12028; counter at **x28+0x30**,
not x25 as in FP) with jump table at 0x2d12068 (tags 1..22).

| challenge | job (fn) | recv tag | what it does | report field |
|---|---|---|---|---|
| E: [path] | #5 0x2b6099c | 4 | each path = `bundle_dir.join(p)` (absolute paths used as is, `..` not normalized); read file, **XXH3-64 (seed 0)** | `H`: [{A: full path, B: xxh3 (u64-obf), -1 if unreadable}] (one entry per path) |
| C: [envname] | #19 0x2bc4ec0 | 1 | main hashes each name with the same FNV-1a (basis 0x34713134B27E17BE) and passes only hashes; job iterates `environ`, splits at `=`, FNV(name) ∈ set → keeps whole `NAME=VALUE` | `D`: ["NAME=VALUE", ...] |
| A: [class] | #6 0x2beb690 | 12 (CR-only) | `objc_getClass(name)` for each (after inline-hook prologue check of objc_getClass, 0x2bf89dc) — first existing class | `B`: first found class name, "" if none |
| B: [symbol] | #8 0x2c077f4 | 13 (CR-only) | `dlsym(RTLD_DEFAULT, name)` (0x2c14b7c) then `dladdr` (0x2c15814) — first resolvable symbol | `C`: {A: basename(dli_fname), B: query, C: dli_sname (e.g. "_open"), D: dlsym() absolute address (u64-obf)}; all ""/0 if none |
| D: [imgname] | #24 0x2bc510c | 9 | iterate `_dyld_image_count/_dyld_get_image_name` (outer: images, inner: names), substring/name match | `G`: {A: full path of first matching image, B: {A: iteration index at match, B: n_images*n_names}} ("" and A=B=total if none) |
| — | #22 0x2c5bb20 | 10 | same as FP job22 (SHA-512 hex + image counts) | `E`: {A: SHA512 hex, B:{A:68,B:68}} (= FP D.D) |
| — | #25 0x2c23e40 | 22 | **`task_info(mach_task_self, TASK_EXTMOD_INFO=19)`** (0x2c3e414) | `F`: {A: task_for_pid_count, B: thread_creation_count, C: thread_set_state_count, D: thread_set_state_caller_count}; all -1 if task_info fails |

All big jobs (6,8,22,24,25) start with the same anti-debug preamble: TASK_DYLD_INFO + `mach_vm_read_overwrite` of
all_image_infos, `task_threads`+`thread_get_state(ARM_DEBUG_STATE64=15)` (hw breakpoints), direct-SVC getppid/getpid/
sysctl(KERN_PROC_PID) (P_TRACED); results not in the report (trap/kill paths). The ~500 malloc/free pairs per job are
string-blob decryptions.

**Job #25 ("221KB mega job")**: functionally it only reads the kernel's external-modification counters
(TASK_EXTMOD_INFO → vm_extmod_statistics: task_for_pid / thread_create(_running) / thread_set_state done *by other
processes* on this task). Non-zero values = debugger/injector (lldb, frida, Cycript, task_for_pid-based cheats).
Size is string-decrypt + anti-debug boilerplate (80k insns executed, 51k distinct). Emulator: values injected via the
TASK_EXTMOD_INFO handler (EXTMOD=[0x11..0x66] → F={17,51,85,102} proves field mapping: uuid@+0, stats @+0x10 =
[sp+0x210/0x220/0x230/0x238]).

"Jobs #2/#3" from the vtable list are not jobs: vtable idx 2/3 at 0xb39eb40/0xb39eb60 are serde `Expected` impls
writing "struct ReportRequest" / "struct DataContainer" (0x2b549e4/0x2b549b4); idx0 "a sequence", idx1 "a string".

## 4. Response format (client → server)

```
resp      = Base64_std_padded( R || AES-256-CBC(same key, same IV, PKCS7(outer)) )
R         = 1 random byte = thread_rng_next_u32() & 0x7f (0x2b58754, inserted at 0x2d2e79c)  -- NOT in FP output
outer     = {"A": "<inner JSON as string>", "B": FNV-1a64(inner)}   (same basis 0x34713134B27E17BE; B is plain u64, not obf)
inner     = {
  "A": {"A": u64obf(unix_seconds), "B": V1("0.2.1"), "C": V1(nonce)},     # timestamp from gettimeofday/SystemTime 0x2d11e38
  "B": V1(first ObjC class found from list A) | "",
  "C": {"A": V1(image basename), "B": V1(query), "C": V1(dli_sname), "D": u64obf(symbol address)},
  "D": [V1("NAME=VALUE"), ...]                       # env matches for list C
  "E": {"A": V1(SHA512 hex), "B": {"A": u64obf, "B": u64obf}},     # job22
  "F": {"A": u64obf, "B": u64obf, "C": u64obf, "D": u64obf},       # job25 extmod counters
  "G": {"A": V1(image path), "B": {"A": u64obf, "B": u64obf}},     # job24
  "H": [{"A": V1(path), "B": u64obf(xxh3)}, ...]                    # job5
}
u64obf(x) = ROR64(x ^ 0x23FE0D2357ECF7A2, 22)   (decode: ROL64(v,22) ^ K)
V1(s)     = per byte: st0=0xA4; x = rol3(rol3(rol1(b^st)^0x5F)^0xB0); st=x; y = ror1(x^0x29); emit chr(0x20|y>>4), chr(0x20|y&15)
```
Binding: nonce echoed (V1) in A.C, timestamp in A.A, whole inner integrity-tagged by FNV in outer.B, then AES. There is
**no keyed MAC / signature**: key/IV are static in the binary and FNV is unkeyed, so both challenge and response are
fully forgeable by anyone with the binary (server can only check freshness via nonce+timestamp).
V1 / u64obf / AES are the same primitives as the FP report; the only CR differences are the extra random prefix byte and
the outer FNV field.

Example (emulator, list A=[UIView,NSObject,ImGuiDrawView], B=[MSHookFunction,open,dlopen,malloc], C=[HOME,PATH,
DYLD_INSERT_LIBRARIES]) decoded: B="UIView"; C={A:"libsystem_kernel.dylib",B:"open",C:"_open",D:0x1000c774};
with fixed environ: D=["HOME=...","DYLD_INSERT_LIBRARIES=/usr/lib/TweakInject.dylib","_MSSafeMode=0"];
E=["Info.plist","Standoff2"] → H xxh3 = 10984766972745922332 / 312898811677807448 (match offline xxh3_64).
D=["UnityFramework"] → G={A:".../UnityFramework", B:{A:67,B:68}}. Full dumps in outputs/.

## 5. Emulator status
Bench changes for CR mode (now built into `tools/emu/warden_emu.py`):
- recv hook: CR call site (LR==0x2d1202c) uses **x28+0x30** as pending counter.
- `task_info` handler for flavor 19 (TASK_EXTMOD_INFO, reply msgh_size 104); values in global `EXTMOD`.
- submit hook logs job input (Vec<String> / Vec<u64>).
- mode `crm <cases.json>` runs many `[request, nonce]` cases in one emulator instance (load ~60 s once,
  each case ~1–20 s; job 22 SHA-512 is the slow one).
- `environ`: chomper's environment is not visible through `UnityFramework`'s `_environ` (GOT `0xacd04e0`),
  so the bench writes a test environment for job 19.

Tools: `tools/cr/make_challenge.py` (`mk` builds a challenge from the five lists, `open` decrypts one,
`dec` decodes a response), `tools/emu/warden_emu.py cr|crm`, `tools/report/decode.py` (schema `schema_cr.json`).

## 6. IDA names
`0x2d31834` base64_decode_std, `0x2d30654` str_from_utf8, `0x2b58754` thread_rng_next_u32.

## 7. Open items
- ~~Exact match semantics of job 24 and of the G.B counters~~ — closed: case-insensitive substring, N×index / N×count ([08 §2](08-static-closeout.md)).
- ~~Whether job 6 / job 8 stop at the first hit~~ — closed: the job leaves the loop on the first hit ([08 §3](08-static-closeout.md)).
- Real-device values: C.D is a raw pointer (ASLR) — server likely only checks image/sname; F on clean device expected 0s.
- ~~Anti-debug preamble outcome~~ — closed: every detection ends in the crash trap ([08 §4](08-static-closeout.md)).
- Server-side list contents unknown (no captured real challenge); craft with `tools/cr/make_challenge.py`.
