# 02 — Fingerprint main: field map, crypto pipeline, strings, control flow

`warden_fingerprint_main` `0x2cb1bb4` (`0x41860` bytes): how the 19 job results become the
encrypted report. The field map below was proven by replacing each job message with marker
values in the emulator ([09](09-emulation.md)) and diffing the decoded JSON.
```mermaid
flowchart LR
    subgraph JOBS["19 FP jobs"]
        J["Msg{tag 1..21}"]
    end
    J -->|"recv 0x2cb12c0"| SL["stack slots<br/>(jump table 0x2cd5d54)"]
    T["gettimeofday → A.A"] --> SER
    V["'0.2.1' → A.B"] --> SER
    SL --> SER["serializers<br/>V1 strings · ROR64(x^0x23FE…,22)"]
    SER --> IN["inner JSON {A,B,C,D}"]
    IN --> FNV["FNV-1a64<br/>basis 0x34713134B27E17BE"]
    IN --> WR["{&quot;A&quot;: inner, &quot;B&quot;: fnv}"]
    FNV --> WR
    WR --> AES["AES-256-CBC + PKCS7<br/>key schedule 0x2b60244<br/>key @0x9ed9de0 (REV32), IV @0x9ed9e70"]
    AES --> B64["Base64 0x2d31490"] --> OUT["C string → Instance.Get()"]
```

```mermaid
flowchart TB
    R["report"] --> A["A header<br/>A time · B version · C nonce"]
    R --> B["B filesystem<br/>A JB path / bundle canary · B sandbox write<br/>C /var canary · D root mounts"]
    R --> C["C package<br/>A mobileprovision · B cryptid<br/>C LC_LOAD_DYLIB · D data.unity3d XXH3"]
    R --> DD["D runtime<br/>A ppid · B P_TRACED · C frida port · D code SHA-512<br/>E blacklist · F substrate · G frida · H env<br/>I hooked fns · J h5gg · K csops"]
```

## 0. Obfuscator: `goldberg` 0.1.0 (github.com/frank2/goldberg)
Source read (crate 0.1.0, src/engine.rs). What it does and how it shows up in the binary:
- `goldberg_stmts!` -> `loop_match()`: N statements get random u32 idents id[0..N]; `key[i]=id[i]^id[i+1]`; arms shuffled; body:
  `let mut ident=id[0]; let mut key=0; loop { match ident { id[i] => { stmt_i; key = key_i; } id[N] => break, _ => () } ident ^= key; }`.
  In the binary: state register is XORed with an immediate (`mov w8,#k; movk; eor w24,w8,w24`), dispatcher is a compare tree of `cmp wS, #ident`.
  Order is fixed at compile time (follow id[0] -> ^key -> ...), it is NOT randomized per run. Each `goldberg_stmts!` block = its own loop / state reg.
- `goldberg_string!`: `key: Vec<u8>=random; enc=pt^key; for i {enc[i]^=key[i]}; String::from_utf8`. LLVM partially constant-folds it:
  (a) fully folded -> plaintext built from immediates (e.g. "0.2.1" at 0x2cd5c90: `mov w8,#0x2e30; movk #0x2e32; strb #'1'`),
  (b) enc bytes kept in __const and XORed with immediate/NEON keys (the common pattern), with the enc pointer hidden behind a
  pointer-obfuscation helper `helper(base, k) = base + uxth(f(k))` (296+11 helpers 0x2b5a404..0x2b5d5a4; the helper always round-trips to the
  `adrp+add` address in the same window, verified on ~3700 sites; 347 sites where the key reg was set outside the window were fixed by using the adrp value).
  Long strings use a loop `ldr x9,[blob+i]; ldr x10,[keytab+i]; eor; str` with keytab in __const.
- `goldberg_int!`: 5-14 random ops (add/sub/xor/rol/ror/bswap/rbit) — folded by LLVM; not visible as separate code.
- The ptr-obfuscation helpers and the decoy-string churn are NOT from goldberg (extra layer, see §4).

## 1. Report schema (definitive, from emulator perturbation runs)
Method: the emulation bench patches each received job message in the recv hook, and the outputs are decoded with `tools/report/decode.py`;
runs P1 (all ints/strings/vecs with marker values), B14/B17/B19 (bools) diffed against base. Results: runs/*.log, runs/*_out.txt.

Recv loop: 0x2cd5d04..0x2cd6028 (`warden_result_recv 0x2cb12c0(sp+0xdc0, rx)`; message at sp+0xdc0; tag byte +0; bool at +1, u32 at +4, u64/struct at +8;
jump table 0x9ece784, cases below; after each msg `drop_msg 0x2b5725c`). Loop runs while pending counter [x25+0x30] != 0.

| JSON path | Tag | Job (fn) | slot written by handler | Serializer / encoding |
|---|---|---|---|---|
| A.A | – | main: gettimeofday 0x8f63a14 @0x2cd5c24 -> SystemTime::duration_since(UNIX_EPOCH) 0x2d42338 -> secs | sp+0xbb0 | header 0x2b5fbcc: obf u64 (ROR64(x^0x23FE0D2357ECF7A2,22)) |
| A.B | – | literal "0.2.1" built from immediates @0x2cd5c90 (malloc 5) | sp+0xb80 | 0x2b5fbcc: V1 |
| A.C | – | empty String (FP has no nonce; CR fills it) | | 0x2b5fbcc: V1 ("" ) |
| B.A | 16 | job11 0x2b625f8 (input = realpath(exe) via 0x2cb0ae4 + from_utf8_lossy 0x2d30654 @0x2cd502c) | *[sp+0xb68] (String 0x18) | inline @0x2cd6284: V1 |
| B.B | 14 | job16 0x2b7d584 (path probe/unlink) | byte sp+0xc00 | 0x2b5f3c4 bool (raw) |
| B.C | 15 | job10 0x2b7db94 | *[sp+0xb60] (String) | inline @0x2cd6424: V1 |
| B.D[] {A,B} | 18 | job4 0x2b7f374 | *[sp+0xb38] Vec<{String,String}> stride 0x30 | inline @0x2cd64ac..: A,B V1 |
| C.A | 17 | job9 0x2b624e0 | byte sp+0xc2c | 0x2b5f3c4 bool |
| C.B | 3 | job12 0x2b606e4 | u32 sp+0xc28 | 0x2b5f538 obf u64 |
| C.C | 2 | job14 0x2b621cc | u64 sp+0xc20 | 0x2b5f538 obf u64 |
| C.D[] {A,B} | 4 | job5 0x2b6099c (input path = realpath(exe dir)/"Data/data.unity3d", join 0x2d40ee8 @0x2ccf44c) | *[sp+0xb20] Vec<{String,u64}> stride 0x20 | 0x2b5f778: A V1, B obf |
| D.A | 20 | job23 0x2b9ba10 | i32 (sxtw) sp+0xc50 | 0x2b5f538 obf |
| D.B | 19 | job17 0x2b9b914 (sysctl P_TRACED) | byte sp+0xd3c | bool |
| D.C | 8 | job13 0x2ba911c (frida tcp 27042) | byte sp+0xd3d | bool |
| D.D {A,B{A,B}} | 10 | job22 0x2c5bb20 (SHA512 hex + 2 counts) | *[sp+0xb40] {String,u64,u64} 0x28 | 0x2b5efc0: A V1, B.A/B.B obf |
| D.E | 9 | job24 0x2bc510c | *[sp+0xb48] | 0x2b5efc0 |
| D.F | 5 | job20 0x2be3800 (substrate scan) | *[sp+0xb50] | 0x2b5efc0 |
| D.G | 6 | job21 0x2be631c (frida scan) | *[sp+0xb58] | 0x2b5efc0 |
| D.H[] | 1 | job19 0x2bc4ec0 (environ, FNV) | *[sp+0xb08] Vec<String> stride 0x18 | strings V1-encoded inline in main, then 0x2b5ede0 (array writer, no further encoding) |
| D.I {A[],B} | 11 | job18 0x2ba9514 (5 hooked fns) | *[sp+0xb10] {Vec stride 0x58, u64} 0x20 | inline @0x2cd6dc8..0x2cd7840: A,B V1; C,D obf; E[2] obf; B obf |
| D.J | 7 | job7 0x2be8ce0 (h5gg scan) | *[sp+0xb30] | 0x2b5efc0 |
| D.K | 21 | job15 0x2ba9040 (csops flags) | u32 sp+0xd38 | 0x2b5f538 obf |
Tags 12,13: brk in FP (CR only).

Empty-in-emulator fields are explained: B.A/B.C/B.D/D.H are filled only when jobs 11/10/4/19 find something (they return empty String/Vec on a clean device). Patching them in shows they are serialized normally (P1 run).
Presence: every key is always present (serde struct, no skip_serializing_if); arrays may be empty; strings may be "".

## 2. A.A / A.C
- A.A = unix time in seconds: gettimeofday(&tv,NULL) @0x2cd5c24; tv_usec*1000 < 1e9 check; Duration since epoch via 0x2d42338; seconds stored. Not a counter, not random. Obfuscated as every u64.
- A.C = "" in FP (the second String of the header struct; CR uses it for the server nonce).

## 3. Output pipeline (all in Rust, in the FP main)
1. serde_json-style compact writer into a String (keys are PLAIN single letters "A".."K" from 0x9ed0d64 "AB…"); field helpers:
   0x2b482e4 json_write_escaped_str, 0x2b5f538 field_u64, 0x2b5f3c4 field_bool, 0x2b5fbcc header(A), 0x2b5efc0 {str, {u64,u64}}, 0x2b5ede0 Vec<String>, 0x2b5f778 C.D vec. (renamed in IDA)
   - strings: V1 stream cipher (state 0xA4, 0x5F, 0xB0, 0x29, nibble|0x20) inlined in each serializer — keyless, deterministic, no per-request state. Earlier-notes "dynamic V1 keys" claim is WRONG.
   - u64: `ROR64(x ^ 0x23FE0D2357ECF7A2, 22)` applied at serialization (e.g. `__ROR8__(a3[3]^C,22)` in 0x2b5f778).
   - bools raw.
2. Inner JSON string S is wrapped: `{"A": "<S as escaped JSON string>", "B": FNV1a64(S)}` built @0x2cf07c0..0x2cf08bc.
   B = FNV-1a 64 with NON-standard offset basis 0x34713134B27E17BE, prime 0x100000001B3, over the bytes of S; written RAW (not obfuscated). Verified on emulator output.
3. AES-256-CBC in Rust (earlier-notes "C# layer" claim WRONG): key schedule 0x2b60244 -> 0x2b605b0 (loads key 0x9ed9de0/0x9ed9df0, T-tables 0x9ece/0x9ecf), PKCS#7 pad @0x2cf08d8, CBC loop inline @0x2cf0974.. with IV q2 = file[0x9ed9e70]. Key (REV32 of rodata) 09377970cd99f0e5e1056944fe0bbcd1a9a1dd3e21bf04e347cc83cfb9bd186a, IV 8765f83a8f2f48c2f6f94149c08f39d5 — static.
4. Base64 standard: 0x2d31490 (alphabet 0x9ed2d4a), '=' padding added inline @0x2cf2608; str::from_utf8 0x2d33a78; NUL check + CString 0x2d302fc; result pointer kept under the global mutex (pthread_mutex_lock @0x2ccd444 / unlock @0x2cf2994), freed by _vceqzq_s8.
5. Per-request variability: only A.A (time) and data. Static IV => first ciphertext block is constant across requests (`APrnqmeuD2f6Aw/aHAohl…`).

## 4. Strings
  Generated by blob_emu.py (unicorn, whole image mapped, window emulation around every BL to the 307 ptr helpers, plus a pass over every malloc call site),
  build_strings.py merges/fixes.
- The static pass (keyless V1) decodes ~37 real plaintexts. It does NOT cover the **job-11 keyed blob table** at `0x9ed304c..0x9ed5da1` (123 blobs, 64-128 B):
  keyless V1 turns those into base62 noise, which an earlier version of this map wrongly tallied as ~130 "decoys". They are the 127-entry jailbreak path
  list and are decrypted by running the genuine Rust decode in emulation -> `data/maps/1.2.0-job11-paths.json` ([03 job 11](03-jobs-small.md), [09](09-emulation.md)).
- Genuine decoys are few: `cheating_detected` (never used anywhere), `/opt/application/config.ini`, `/opt/application/logs/debug.log`, and one random alnum pad.
  Separately, a runtime **decoy-churn** loop pushes throwaway strings into a scratch Vec and frees them (`len-=1; free(v[len]); v[len]=new`) — anti-analysis churn,
  results never used (FP main 0x2cb1bf0..0x2ccbd1c and 0x2cd7eac..0x2cf07c0); those transient strings are not table entries.
- Real XOR-blob strings (29): /var, /Applications, /private/, /var/stash/{Library/Ringtones,Library/Wallpaper,usr/include,usr/libexec,usr/share,usr/arm-apple-darwin9},
  open, task_info, dlsym, dladdr, _dyld_get_image_name, __TEXT, __text, il2cpp, __cstring, __ustring, __objc_stubs, __objc_methname, __objc_classname,
  __objc_methtype, __stubs, __stub_helper, "System/Library/F…", Data/data.unity3d (0x9ed6d75), "0.2.1" (immediates).
- Earlier-notes "280+ blobs": helper-derived __const addresses total 208, of which ~150 are strings (mostly decoys); the rest are 4-byte SVC-number
  table entries (0x9ed9ff0/0x9ed9ff8) and pointer tables. Detection literals (frida/substrate/h5gg names, jailbreak paths beyond /var/stash, env names)
  are NOT stored as XOR blobs: they are compared as hashes (environ FNV) or fully folded into immediate compares in the jobs (outside FP main scope).
- 7 sites remain 'partial' (last bytes keyed by regs from outside the window).

## 5. CFF of the main (goldberg loops) and high-level order
cff_scan.py: two goldberg loops in FP main: w24 loop (27 idents, dispatcher 0x2cce150..0x2cce4b0, 20 key-XOR sites) = job submission block;
w27 loop (5 idents, dispatcher 0x2cd5bb4..0x2cd5c10) = time/version/recv block. Constants: data/maps/1.2.0-cff-order.txts.json. Executed sequence (runs/cff_order.txt):
1. prologue; decoy string churn (twice); pool/channel init 0x32f6518; global mutex create 0x2d3fef0 + lock.
2. w24 loop, states in order -> submitted job: f144c58e job14 | 1cbf1bca job12 | b4ca11e3 job9 | 956bc67b [main: realpath(exe) 0x2cb0ae4 -> PathBuf::join "Data/data.unity3d" 0x2d40ee8 -> from_utf8_lossy 0x2d30654] job5 |
   d12dc557 job20 | 3b5ed2b9 job21 | a7c0e315 job7 | 9911beb1 job10 | a197c1da job16 | 6b5c5fe4 job4 | 0bc76c02 job19 | aac586ea [main: realpath(exe) -> lossy] job11 |
   d1d439d7 job17 | 39dc7f43 job23 | 14b0dcaf job15 | 3c3d7306 job13 | f7435b82 job24 | 9cece0b9 job22 | 69803466 job18 | f590db3e exit.
   Each submit increments the pending counter [x25+0x30].
3. w27 loop: 54831ff1 version "0.2.1" | 3886f190 gettimeofday->A.A | 6d0a21ea recv loop (until counter==0) | a79817a7 exit (key 0xca92364d etc.).
4. Serialize (0x2cd6090..0x2cd78b0) -> decoy churn -> wrap+FNV -> AES-CBC -> base64 -> CString -> mutex unlock -> return.
Main-thread checks besides jobs: none of detection nature; main only computes paths (realpath of bundle exe) for jobs 5 and 11, time, version.

## Open items
- Semantics of job outputs (C.B job12, C.C job14 =21, D.A job23 =1, D.E/D.F/D.G/D.J pair counts, B.A/B.C contents) belong to job analysis.
- D.I.B source (u64 at msg+0x20 of tag11) not perturbation-tested (assumed from handler copy of 0x20 bytes).
- 7 partial string decodes; job-level immediate/hashed detection literals not extracted here.
- CR main (0x2cf3414) pipeline assumed identical (same serializers/AES) — not verified.
