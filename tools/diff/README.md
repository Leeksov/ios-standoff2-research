# Version-diff toolkit

Analyse a new Standoff 2 build and diff its Warden module against the builds already in
`data/`. Python 3, `capstone` and `unicorn` only (plus `chomper` for the optional emulator
inputs); no IDA, no hardcoded addresses.

| File | What it does |
|---|---|
| `fetch.py <ipa> -o dir` | pull `Info.plist`, the main executable and `UnityFramework` out of an `.ipa` (`--data`: `Data/data.unity3d`, `--frameworks`: every Mach-O under `Frameworks/`); prints version, build, suggested tag and SHA-256 |
| `extract.py --framework UF [--app APP \| --ipa IPA] --tag T` | anchors, constants, jobs, recv tables, SVCs, strings, anti-tamper sites → `data/build/T.json` and `data/maps/T-{funcs,jobs,strings,svc,antitamper}.json` |
| `dump_anchors.py --framework UF` | the anchor part of `extract.py` as JSON on stdout (≈4 s) |
| `diff.py A B [-o report.md]` | Markdown report between two extracted builds |
| `selftest.py --framework UF [--app APP] [--quick] [--emu]` | regression test against 1.2.0 (extracts into a temp dir) |
| `catalog.json` | job roles of the reference build (index → role, tag, report field) and the 0.38.0-era anchor addresses from earlier public notes |

## Add a new build in 3 commands

```bash
python3 tools/diff/fetch.py path/to/Standoff2-<ver>.ipa -o /tmp/so2-<ver> --data   # prints the tag
python3 tools/diff/extract.py --app /tmp/so2-<ver>/Payload/Standoff2.app --tag <ver>
python3 tools/diff/diff.py 1.2.0 <ver> -o docs/diff-1.2.0-vs-<ver>.md
```

`extract.py --ipa` does the first two steps in one go (temporary extraction, removed
afterwards). An existing `data/build/<tag>.json` is merged: keys that only the emulator can
produce (the job-24 blacklist) survive a re-extraction unless `--overwrite` is given. To fill
them for a new build:

```bash
python3 tools/emu/warden_emu.py fp --framework $UF --app $APP --out /tmp/emu --dump-blacklist --svc-log
python3 tools/diff/extract.py --framework $UF --app $APP --tag <ver> \
    --blacklist /tmp/emu/job24_blacklist.json --dyn-svc /tmp/emu/svc_dyn.txt
```

## Pipeline

```mermaid
flowchart LR
    IPA(["ipa"]) -->|fetch.py| APP["Standoff2.app"]
    APP --> UF["UnityFramework"]
    UF --> EX["extract.py"]
    subgraph LOC["locators (common/)"]
        W["warden.py<br/>exports → mains<br/>no-unwind run = module"]
        AN["dump_anchors.py<br/>pool · vtables · recv tables ·<br/>needles · traps · hook checks"]
        CR["wcrypto.py<br/>AES key/IV · V1 · u64 · FNV"]
        SV["svc_scan.py"]
        ST["strdec.py"]
    end
    EX --- W & AN & CR & SV & ST
    CAT[("catalog.json<br/>+ data/build/1.2.0.json")] -->|"job roles by hash / needle / size"| EX
    EMU["emu/warden_emu.py"] -.->|"blacklist, svc log"| EX
    EX --> J1[("data/build/tag.json")]
    EX --> J2[("data/maps/tag-*.json")]
    J1 & J2 --> DIFF["diff.py A B"] --> MD["Markdown report"]
```

## How it works

**Module bounds.** The three exports (`____rdtsc`, `_vpmaxq_u8`, `_vceqzq_s8`) are single
`b` instructions into the FP main, the CR main and the wipe routine. The Rust module has no
compact-unwind info, so `__unwind_info` folds it into one entry with encoding 0; that run
(`0x2b4737c–0x2d43fb0` in 1.2.0) is the module. Function starts inside it are BL targets,
vtable pointers, export targets and `stp …,[sp,#-N]!` prologues after a terminator.

**Pool and jobs.** `submit` is the BL target most often called with `x3 = adrp+add` into
`__DATA_CONST` (the job vtable); `recv` is the BL target followed by
`ldrb wT,[sp,#n]; cmp wT,#empty; b.eq`. The vtable table is the contiguous run of 32-byte
`{drop, size, align, call}` records (both pointers are chained-fixup rebases into the module)
around the vtables passed to `submit`. Jobs get a role from `catalog.json` by masked-byte
hash, then needle, then index with size within 25 %.

**Recv tables.** Before each `recv` call `ldr x8,[xC,#0x30]; cbz` names the pending-counter
register (`x25` in FP, `x28` in CR). After it, `sub w8,wTag,#1; cmp w8,#N; b.hi; adr x9;
ldrsw x10,[xT,x8,lsl #2]` is the tag dispatch; the table address is the last `adrp+add` into
`xT` in the same function whose entries all land in the module. Each case gets the stack slot
its handler writes (`value` = copied in place, `ptr` = pointer to a heap slot) and `brk` for
tags that belong to the other mode.

**Needles.** `add x9,xBuf,#k; b L` followed by an unrolled
`ldurb/ldrb w10,[x9,#off]; cmp w10,#c; b.ne` chain gives the needle, the loop entry, the
found / not-found targets and the stack slot of the length — exactly what the emulator's scan
acceleration needs.

**Masked hashes.** Function hashes zero branch targets, ADR/ADRP immediates, literal loads
and `add` immediates, so a function that only moved keeps its hash.

**Matching in `diff.py`.** Jobs are matched by role. Functions: unique masked hashes present
in both builds give the dominant shift; a function at the shifted address with another hash is
"changed in place", the rest is new or removed.

## Sanity check

`python3 tools/diff/diff.py 1.2.0 1.2.0` must report no change; the output is kept in
[`docs/10-version-diff-sample.md`](../../docs/10-version-diff-sample.md). `selftest.py` checks the
hand-established values of 1.2.0:

| Check | Expected |
|---|---|
| code delta vs the 0.38.0-era addresses (FP main, CR main, submit, recv) | `+0x4A533C`, consistent |
| exports → mains | `0x2cb1bb4`, `0x2cf3414` (FP main size `0x41860`) |
| pool | submit `0x2b50848`, recv `0x2cb12c0`, empty tag `0x17` |
| vtables | 26 at `0xb39eb00`, the 22 job entry points; FP submits jobs 4, 5, 7, 9–24 |
| recv tables | FP `0x9ece784` (21 tags, 12/13 = `brk`, counter `x25`), CR `0x9ece908` (22 tags, counter `x28`) |
| crypto | key `REV32(@0x9ed9de0)`, IV `@0x9ed9e70`, V1 `A4/5F/B0/29`, u64 mask `0x23FE0D2357ECF7A2` ror 22, FNV basis `0x34713134B27E17BE` |
| needles | jobs 7 / 20 / 21: `com.test.h5gg`, `com.saurik.substrated`, `re.frida.Gadget` |
| SVC | 232 sites: 106 getppid, 90 dup (trap epilogues), 17 getpid, 16 sysctl, 2 access, 1 csops; all equal to `data/svc_numbers.json` |
| strings | 307 helpers, 4919 decoded sites, version `0.2.1` |
| anti-tamper | 90 crash traps, 91 inline-hook check sites |
| vectors | `V1("0.2.1") = ")(# &#,-%-"`, `obf(21) = 12961039288521493855`, wrap/unwrap with the CR prefix byte |
| `--app` | D.D.A (Standoff2 + UnityFramework) `605ECB78…277312`, `xxh3(data.unity3d) = 10114154827141908376` |
| `--emu` | emulated FP report decodes, `C.C = 21`, `D.E.B = 1428/1428`, D.D.A as above, 19 jobs |
