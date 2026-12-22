# 07 — C# integration

Source: an Il2CppDumper dump of 1.2.0 (`dump.cs`, `script.json`, `stringliteral.json`, `global-metadata.dat`; not committed). All addresses = `UnityFramework` VA (== file offset).

```mermaid
sequenceDiagram
    participant UI as Sign-in flow
    participant AC as _Services.AppCheck
    participant I as Instance.Get()
    participant DC as DCDevice
    participant AU as XxxAuthRequest
    UI->>AC: Fetch (ycw.Fetch 0x8CA3898)
    AC->>I: Get() → FP report bytes
    AC->>DC: generateToken (15 s timeout)
    AC->>AU: AppVerification{environment = FP bytes, appSnapshot[ios-devicecheck] = token, isRooted = File.Exists × 10}
    AU-->>UI: auth result / restriction code
```

```mermaid
flowchart LR
    REL["Bolt Relay session<br/>provider 'warden'"] --> TR{"trigger"}
    TR --> T1["session open"] & T2["match start/finish"] & T3["round start/finish"] & T4["ping every 60 s"]
    T1 & T2 & T3 & T4 --> CR["Instance.Get(arg, nonce)<br/>bou.ProcessAsync 0x8DAB6D4"]
    CR --> ANS["relay 'feature' (data | status)<br/>15 s timeout, retry queue"]
```


**Headline: the earlier public notes' class map (BCBBAAECEHHCHAE, CHDFAEFBHDBFFFA, FBDEFGGGCEBAGBE, GHAGFGGCBBEDFEG, Short/Full scan enum ...) is from an older build and doesn't apply to this one.**
In 1.2.0 the Warden is called from two new assemblies:
- `_Services.AppCheck.dll` (TypeDef 30052..30112) calls `Instance.Get()` (no-arg) once during sign-in. The result goes into `AppVerification.environment`.
- `_Services.Integrity.dll` (TypeDef 30113..30164) calls `Instance.Get(arg, nonce)`. This is a server-driven challenge/response session. Answers travel over the Bolt **Relay** RPC (`provider="warden"`).

The code has no "Short vs Full" scan mode any more. The two modes are `Get()`, which calls native `___rdtsc` (the fingerprint), and `Get(arg,nonce)`, which calls native `vpmaxq_u8` (challenge-response).

Obfuscated names are lowercase 3–4 letter names (e.g. `bhc`, `bou`). Literals in both assemblies are encrypted by a per-assembly
`<PrivateImplementationDetails>{GUID}.a` class: `a_(idx,off,len)` = `UTF8.GetString(a__, off, len)`, where
`a__[i] = blob[i] ^ (i ^ K)`. Blobs come from global-metadata.dat:
| assembly | blob (metadata off, len) | K | decryptor |
|---|---|---|---|
| _Services.AppCheck | 0xC475F8, 336 | 0x80 | 0x8CA6A44 |
| _Services.Integrity | 0xC480E8, 221 | 0x66 | 0x8DB272C (cctor 0x8DB2830) |
| _Infrastructure.Relay | 0xC85088, 112 | 0x19 | 0x88B4EC0 |

---------------------------------------------------------------------------------------------------
## 1. Axlebolt.Warden.IOS.Instance (Axlebolt.Warden.IOS.dll)

| method | addr | body |
|---|---|---|
| `Task<byte[]> Get()` | 0x398C8D8 | starts `<Get>d__3` |
| `<Get>d__3.MoveNext` | 0x398CBB0 | `ptr = await Task.Run(() => ___rdtsc())`, then `s = Marshal.PtrToStringUTF8(ptr)`, then `vceqzq_s8(ptr)` (wipe+free, 0x398CAE0), then `return Encoding.UTF8.GetBytes(IsNullOrEmpty(s) ? "native_empty" : s)` |
| `Task<byte[]> Get(string arg, string nonce)` | 0x398C9C0 | starts `<Get>d__4` |
| `<Get>d__4.MoveNext` | 0x398D1C4 | same as `d__3`, but uses the closure `<>c__DisplayClass4_0.<Get>b__0` (0x398CB50), which calls `vpmaxq_u8(arg, nonce)` |
| externs | 0x398CADC `___rdtsc` / 0x398CAE0 `vceqzq_s8` / 0x398CAE4 `vpmaxq_u8` | |

**No managed encryption or AES of the Warden output** (answers task item 3).
- The byte[] is exactly the UTF-8 bytes of the C string the native side returns. That string is already the Base64(AES-CBC) report.
- If the native side returns an empty string, the byte[] is the literal `"native_empty"` (literal slot 0xBA2F8E8).
- No consumer transforms the byte[] either:
  - AppCheck uses `ByteString.CopyFrom(bytes)` and passes it straight into `EnvironmentInfo.environment` (0x74D8298).
  - Integrity wraps it in `uah.payload`, and `scc.SendAnswerAsync` sends it as the raw bytes value of relay parameter `"data"`.
- The only encryption is the transport layer (Bolt RPC). `Axlebolt.RpcSupport.Encryption.SymmetricEncryption` is AES-128, but here it only protects the local cache (static key/IV) and decrypts an embedded certificate (`ConnectionHelper.GetRawCertificateData` 0x7A011D8).

---------------------------------------------------------------------------------------------------
## 2. Call graph

### 2a. Sign-in path → AppVerification (runs once per fresh authorization)
```
ttt (launch/sign-in flow, TypeDef 24065; field hbr jnkx)
  ttt.<Verification>d__27.MoveNext 0x87CDCA0  -> hbr.bkad(ct) = ycw.Fetch
    ycw.<Fetch>d__10 0x8CA3440 (cache check) -> ycw.<Fetch>d__9 0x8CA3898:
       each step is wrapped in zix.tnni(histogram, step, fn)   (metric: client_auth_appcheck_duration_seconds etc.)
       1. payload     = mrz.lqio()            0x8CA258C  (vqu)
       2. application = eli.kvyr()            0x8CA0678  (qoj)
       3. environment = bhc.gczk()            0x8CA1ABC -> bhc.<GetEnvironmentVerdict>d__7 0x8CA2110
                          token   = await bhc.vwqz() 0x8CA1C44 -> <GetToken>d 0x8CA1D2C -> new Instance().Get()  [0x8CA1DE8 BL 0x398C8D8]
                          version = ihs.nfci(ezk.flm())  (digits of app version/build string; 0 if none)
                          -> new tal.Environment(token, version)
       4. device      = pwf.qjhv()            0x8CA1434 -> d__3 0x8CA15C0
       -> tal(app, env, payload, device) cached in ycw.rwac, ccin = UtcNow
  gmx.<SignIn>d__6 0x8C9222C (gmx = ccq.thi(cred, tal appCheckVerdict, ...))
       Verification v = lpi.lsv(tal)  0x8C92C2C      (DeviceInfo from lpi.xds(tal) 0x8C943D4)
       -> IBoltPlayerApi.SignInAsync(credential, verification, deviceInfo, ...)  -> stored in BoltPlayerApi._verification (+0xC0)
BoltPlayerApi.InitializedPlayerApiState.<AuthorizeAsync>d__1 0x3D697A8
  -> PlayerApiState.GetAuthorizationTokenAsync 0x3D62220 (<..>d__30 0x3D68B6C)
     -> PlayerApiState.GetAppVerificationAsync 0x3D61FA0 -> <GetAppVerificationAsync>d__28.MoveNext 0x3D68088  (sole AppVerification producer)
     -> {Guest,Google,GoogleAuthIdToken,AppleId,GameCenter,Facebook,Vk,Huawei,BoltId,Oct,Yandex,Test}AuthRequest.appVerification (field #2)
```
- The Warden fingerprint therefore runs once, when the launch flow fetches the AppCheck verdict.
- The resulting `tal` is cached by `ycw`. The `Fetch(TimeSpan cacheExpiration)` overload, `rdrs` (0x8CA2F00), re-runs it only after the cache expires.
- `AuthenticatedPlayerApiState.AuthorizeAsync`/`HandshakeAsync` (reconnect) reuse the ticket. They don't rebuild AppVerification.

### 2b. Integrity session → Instance.Get(arg, nonce) (server-driven, repeated)
```
lbm : ITickable (0x8DA5EA4 Tick)  -- when the Bolt player API is connected: ipk.dtu() = hxg.OpenSessionAsync, retry with backoff (lbm.gya)
hxg.<OpenSessionAsync>d__11 0x8DA81B8:
   per() reset; token = await scc.oqu()   [RPC Method "token"]   (uint, 0 => fail)
                features = await scc.abr()  [RPC Method "features", params platform/store/cpu_arch]
   session = new jvl(token, features); generation = ++hcfh; yko.kuk(generation)
   await xli(session, generation, qwb.SessionOpened)
triggers -> ipk.apo(qwb, ct) = hxg.SendFeatureAsync -> (WaitForSession, <=5 min) -> hxg.ProcessFeatureAsync
   su (gameplay, TypeDef 15635):  vhv() 0x391C1D4 -> MatchStarted(1)
                                  LateTick 0x391C5F0: GameState 101 -> RoundStarted(2), 103 -> RoundFinished(4)
                                  uqt(GameExitContext) 0x391C42C -> MatchFinished(3)
   wmj : IStartable 0x8DA6D78/six 0x8DA6EB8: every TimeSpan.FromMinutes(1) -> Liveness(5)
   hxg.OpenSession itself -> SessionOpened(0)
hxg.<ProcessFeatureAsync>d__15 0x8DA97BC:
   name = hxg.nyq(trigger) 0x8DA7E10  (dmz.Response.*)
   if session.uzg(name, out payload):                       // server-supplied per-trigger payload
       nonce = session.token.ToString(InvariantCulture)     // uint from RPC "token"
       r = await hxg.frz(payload, nonce)  (15 s timeout hxg.laur -> TimedOut)
             -> xen.zjn = bou.zjn 0x8DAB5B8 -> bou.<ProcessAsync>d__2 0x8DAB6D4:
                   uah.Answered(await new Instance().Get(featurePayload, nonce))   [0x8DAB7A4 BL 0x398C9C0]
       status = TimedOut->"timed_out", Failed->"sdk_error", else null   (also "no_sdk" for NotSupported)
       yko.wfh(generation, name, r.payload, status) 0x8DA9DC4   (queue max 32, backoff 1s..30s, 5-min expiry)
yko.<FlushOnceAsync>d__19 0x8DAC9B4 -> scc.lmo = <SendAnswerAsync>d__7 0x8DAEB20:
   params: name=<featureName>, and either status=<status> or data=<answer bytes>
   -> scc.iii("feature", params) 0x8DADD54 -> new gyk(provider "warden", method, params)
   -> faf.yayy (Relay) -> IBoltRelayService.SubmitAsync(dict<string,byte[]>) 0x3D9B808
   -> RelayRemoteService.Execute(ExecuteRequest{map<string,bytes> payload}) 0x3C71208 -> ExecuteResponse{ValueMap values}
   success = (kind==Rejected) || (kind==Accepted)   (Rejected isn't retried)
```
- **Where `arg` comes from:** it's the value for key `dataN` in the server's `features` response, keyed by trigger.
- **Where `nonce` comes from:** it's the decimal string of the uint32 `token` returned by RPC `token`. That is parsed with `UInt32.TryParse(resp["token"], NumberStyles.Integer, Invariant)` in `scc.<RequestTokenAsync>d__5` 0x8DAE6EC.
- Both RPCs go over Bolt Relay with `provider="warden"`.

Feature names (`dmz.Response`, cctor 0x8DB0764), by trigger:
| qwb trigger | value | feature name |
|---|---|---|
| SessionOpened | 0 | `data4` |
| MatchStarted | 1 | `data6` |
| RoundStarted | 2 | `data2` |
| MatchFinished | 3 | `data1` |
| RoundFinished | 4 | `data5` |
| Liveness (every 1 min) | 5 | `data3` |

Response key for the session token: `token`.

Other decrypted Integrity strings:
- `dmz.Method`: `token`, `features`, `feature`, `report`.
- `dmz.Request` keys: `platform`, `store`, `cpu_arch`, `name`, `data`, `status`, `gpid` (ReportedPlayerId), `match_id`.
- `dmz.Status`: `no_sdk`, `sdk_error`, `timed_out`.
- `dmz.atuh` = `warden`.
- `ltq` platform/store/arch values:
  - platform: ios / android / windows / editor / unknown
  - store: app_store / app_gallery / get_apps / dev / google_play
  - cpu_arch: arm32 / arm64 / x86 / x64
- Relay assembly keys: `provider`, `method`.
- Report: `ipk.mal(cgy(reportedPlayerId, matchId))` → `scc.<SendReportAsync>d__8` 0x8DAF0E8. Method `report` with params platform, gpid, match_id. It's called from in-game action `ylm` ("report player", TypeDef 35053).

---------------------------------------------------------------------------------------------------
## 3. AppVerification (Axlebolt.Bolt.Protobuf, TypeDef 93) — field-by-field, this build

Tag numbers were checked in `InternalWriteTo` 0x39C3E04: 08/12/(1a)/22/2a/(32)/3a/42/4a/52.

Producer: `<GetAppVerificationAsync>d__28` 0x3D68088. It reads `BoltPlayerApi._verification` (class `Axlebolt.Bolt.Verification`), which was filled by `lpi.lsv(tal)` 0x8C92C2C.

| # | field | set at | value in this build | original data source |
|---|---|---|---|---|
| 1 | isRooted (bool) | inline store 0x3D68088 (`v5+0x18 = ver.IsRooted`) | `tal.Application.Root` | `eli.apqg()` 0x8CA088C: `File.Exists` over 10 paths (see below). **C# check only; Warden isn't involved.** |
| 2 | apkHash (string) | set_ApkHash 0x39C35D4 (call 0x3D681FC) | **always `"_none"`** | `eli.kvyr` passes `a.q()`="_none" as SignatureHash |
| 3 | jsonForbiddenApps (repeated string) | AddRange (0x3D68088) | **always empty** | lpi.lsv assigns `Array.Empty<string>()` |
| 4 | path (string) | set_Path 0x39C366C (call 0x3D68250) | `UnityEngine.Application.dataPath` | eli.kvyr |
| 5 | contentHash (string) | set_ContentHash 0x39C36FC (call 0x3D68278) | **never set** (null, so setter skipped) | eli.kvyr passes null |
| 6 | appSnapshot (map<string,string>) | MapField.Add(dict) x2 | `{op_system, installer, install_mode, identifier, version}` plus AppCheck token payload `{ "ios-devicecheck": <DC token or "ERROR_…"> }` | `mrz.lqio` 0x8CA258C; `ktu.GetTokensAsync` |
| 7 | n (bytes) | — | **never set** (set_N 0x39C3794 has no callers) | — |
| 8 | e (bytes) | — | **never set** (set_E 0x39C3824 has no callers) | — |
| 9 | environment (EnvironmentInfo) | new EnvironmentInfo + set_Environment 0x3D582DC (call 0x3D68374), version stored inline | `{version=ihs.nfci(app version string), environment=ByteString(Warden Get() bytes)}` | bhc (see 2a) |
| 10 | token (string) | set_Token 0x39C38C4 (call 0x3D68454) only if `AppCheckTokens.DeviceCheck` is non-empty | **effectively never set**: `AppCheckTokens.DeviceCheck` has no setter and `ktu` never fills it, so the DeviceCheck token goes into appSnapshot instead | — |

AppSnapshot keys (mrz.lqio):

| key | source |
|---|---|
| `op_system` | `SystemInfo.operatingSystem` |
| `installer` | `Application.installerName` |
| `install_mode` | `Application.installMode.ToString()` |
| `identifier` | `Application.identifier` |
| `version` | `ezk.flm()` (ApplicationService app version string) |

Root-check paths (`eli.apqg`, `File.Exists` returns true on the first hit). Two of these are directories, and `File.Exists` returns false for directories, so they're effectively dead:
- `/Applications/Cydia.app` (directory, dead)
- `/private/var/lib/cydia` (directory, dead)
- `/private/var/tmp/cydia.log`
- `/System/Library/LaunchDaemons/com.saurik.Cydia.Startup.plist`
- `/usr/libexec/sftp-server`
- `/usr/bin/sshd`
- `/usr/sbin/sshd`
- `/Applications/FakeCarrier.app`
- `/Applications/SBSettings.app`
- `/Applications/WinterBoard.app`

GetAppVerificationAsync gating:
- AppCheck tokens are fetched only if `IPlayerApiConfiguration.AppCheckTokenProvider != null`.
- They also need `IEncryptionProvider.ConnectionUniqueValue` to be non-empty. That value is `HelloResponseV2.uniqueValue` from `EncryptionProvider.ProtoHandshakeAsync` 0x79FEFA0.

### EnvironmentInfo (Axlebolt.Bolt.Protobuf, TypeDef 728)
| field | number | value |
|---|---|---|
| version (int32) | 1 | `ihs.nfci(ezk.flm())`: a digits-only parse of the app version string |
| environment (bytes) | 2 | Warden FP output, as-is (UTF-8 of the native Base64 string, or `"native_empty"`) |

Managed POCO `Axlebolt.Bolt.EnvironmentInfo {byte[] Info; int Version}`.

### RSA N/E
**This build has no RSA key generation.**
- `AppVerification.n/e` are never written.
- The legacy `Axlebolt.RpcSupport.Protobuf.HelloRequest{n,e,iv,sdkVersion}` is never constructed: its `.ctor` 0x79E094C has no callers except its copy-ctor.
- The handshake now uses `HelloRequestV2{sdkVersion}` → `HelloResponseV2{uniqueValue}`.
- `RSA.Create` / `RSACryptoServiceProvider` are referenced only from Google OAuth / Mono X509 / Unity IAP code, never from Axlebolt code.
- So no private key exists and nothing is signed.

---------------------------------------------------------------------------------------------------
## 4. DeviceCheck and other C#-side signals

### DeviceCheck (`_Services.AppCheck`)
- **`jnt : bzg`** (TypeDef 30087)
  - Provider name is `"ios-devicecheck"` (`uhxf` 0x8CA461C).
  - `kbou(nonce)` → `<GetAttestation>d__5` 0x8CA5110 → `new tal.Attestation("ios-devicecheck", await DcDevice.GetDcDeviceString())`.
  - The nonce is ignored.
- **`jnt.DcDevice`**
  - `GetDcDeviceString` d__11 0x8CA4D00:
    - Registers the callback with `registerDCDeviceCallback` (stub 0x8CA4950, native 0x2E080, stores the pointer at 0xC26B160).
    - Calls `requestDCDeviceString` (0x8CA494C, native 0x2E08C). The native side calls `[DCDevice currentDevice]`, checks `isSupported`, then `generateTokenWithCompletionHandler:` with a block at 0xACD93D8.
    - Then polls with `Task.Yield` until it has a result. After 15 000 ms the result becomes `"ERROR_Timeout"`.
  - `OnDcDeviceResult(data, ok)` 0x8CA48C8 stores the base64 token, or `"ERROR_"+msg` / `"ERROR_Unknown"`.
  - If `isSupported` is false, the callback never fires, so the result is the timeout string.
- **`wer : bzg`**
  - Decorator with a 1 h per-nonce cache (`TimeSpan.FromHours(1)`), the `"ERROR_"` prefix, and a histogram.
  - `hpo` and `fdm` are the null/other-platform providers.
- **`ktu : IAppCheckTokenProvider`**
  - `GetTokensAsync(connectionUniqueValue)` d__7 0x8C9EA40.
  - Builds payload `{ att.ProviderName : att.Token }`, plus the key-attestation provider `kfx` if one exists. **No `kfx` implementation exists, so there's no App Attest.**
  - Timeout is 45 s (`ktu.xkbf`), giving `"ERROR_Timeout"`.
  - Returns `AppCheckTokens{DeviceCheck=null, Payload}`.
- Wiring: `ktu.jhex` is called from `RootLifetimeScope.<Configure>b__0` 0x3345CD0. `tsp.cytx` 0x8CA62D0 = InstallAppCheckService.
- Metrics:
  - `client_auth_appcheck_duration_seconds`
  - `client_auth_attest_duration_seconds`
  - `client_auth_key_attestation_duration_seconds`
- The DC token ends up in `AppVerification.appSnapshot["ios-devicecheck"]` (sign-in only).
- The earlier public notes' matchmaking `PlatformSpecificArgs.Apple` path doesn't exist in this build.

### Device verdict
`pwf` d__3 0x8CA15C0 builds `tal.Device`:
- DeviceId = `SystemInfo.deviceUniqueIdentifier`
- DeviceModel = `SystemInfo.deviceModel`
- AdvertisingId = `await nqm.hrbg()` (IDFA)

`lpi.xds` turns it into `Axlebolt.Bolt.DeviceInfo`, which becomes the protobuf `DeviceInfo` (field #3 of the auth requests).

### Other C# anti-cheat signals
- **`Axlebolt.Standoff.Anitcheat` / AntiCheatManager:** not present in this build. There are also no managed `Injected` / `IsFromAppStore` properties; the `*_Injected` matches are Unity internals.
- **Server-driven auth restriction.** `AuthRestrictedRpcException.GetRestrictionCode()` codes are mapped to UI text in `gou..cctor` 0x87BDE20:

| restriction code | UI message |
|---|---|
| `invalid_app_snapshot`, `null_apk_signature` | FilesNotAuthentic |
| `wrong_apk_signature` | UnofficialVersion |
| `forbidden_app` | HackingSoftFound |
| `virtual_environment_detected` | VirtualSpace |
| `ROOT`, `root` | RootFound |

- **Other auth exceptions:**
  - `AppleDeviceCheckRpcException` (TypeDef 2292)
  - `AppleDeviceAuthIsProhibitedRpcException`
  - `DeviceIsBannedRpcException`
  - `IpIsBannedRpcException`
  - `PlayerIsBannedRpcException`
  - `GooglePlayIntegrityCheckRpcException`
  - `BlockedPlayerRpcException`
- **Ban/kick push events.** `IInternalRemoteEventListener` is implemented by `BoltPlayerService.PlayerInternalRemoteEventListener`:
  - `OnPlayerKicked{message}` 0x3DA6E88
  - `OnPlayerBanned{banCode,message,until,banScope}` 0x3DA6F1C
  - `OnDeviceBanned{deviceId}` 0x3DA7158
  - `OnIpBanned{ip}` 0x3DA71D4
  - `OnGameDeactivated` 0x3DA6FE0
- **Ban data messages:**
  - `Banned{banned, untilDate}`
  - `PlayerBan`
  - `SMGlobalBanReceived{code, until}`
  - `CheckBanGamePlayer*`
- `BanMeRequest{code}` exists as a protobuf message, but no RPC service references it (dead).
- Localization keys: `BanMessages.PermanentCheatsBanMessage` etc.
- **Integrity metrics/logs** come from hxg/yko/scc via `ILogger`, plus histogram `zix.tnni` steps in ycw.

---------------------------------------------------------------------------------------------------
## 5. Protobuf messages / RPCs carrying anti-cheat data

| message / RPC | content |
|---|---|
| `AppVerification` (#2 in every XxxAuthRequest; `TestAuthRequest.verification`) | fields above; Warden FP in `environment.environment`; DC token in `appSnapshot["ios-devicecheck"]` |
| `EnvironmentInfo` | version + Warden FP bytes |
| `DeviceInfo` (#3 of auth requests) | deviceId (IDFV), deviceModel, adsId (IDFA), vndrId |
| `RelayRemoteService.Execute(ExecuteRequest{map<string,bytes> payload})` → `ExecuteResponse{ValueMap values}` | Integrity session; payload keys: `provider="warden"`, `method` ∈ {token, features, feature, report}, plus params `platform`, `store`, `cpu_arch`, `name`, `data` (Warden CR answer), `status`, `gpid`, `match_id` |
| `HelloRequestV2` / `HelloResponseV2` | `uniqueValue`, which becomes the AppCheck "connectionUniqueValue" (unused by DeviceCheck itself) |
| Push events | `OnPlayerBanned`, `OnDeviceBanned`, `OnIpBanned`, `OnPlayerKicked`, `OnGameDeactivated`, `SMGlobalBanReceived` |
| RPC exceptions | `AuthRestricted` (codes above), `AppleDeviceCheck`, `AppleDeviceAuthIsProhibited`, `DeviceIsBanned`, `IpIsBanned`, `PlayerIsBanned` |

Dead or legacy:
- `HelloRequest{n,e,iv}`
- `AppVerification.n/e/token/jsonForbiddenApps/contentHash` (unpopulated on iOS)
- `BanMeRequest`

---------------------------------------------------------------------------------------------------
## Open items
- **Exact serialization of the Relay request:** how `faf.<ExecuteAsync>d__4` 0x88B3BF0 lays out the `provider`/`method` keys next to the params in the map<string,bytes>. Not decompiled; the key names come from the decrypted strings only.
- **Content of the server's `features` payloads** (`data1`..`data6`), i.e. what `arg` looks like. This needs a live capture or emulation of native CR (`vpmaxq_u8`) with real values.
- **Whether `ttt.Verification` uses `bkad` or the cache-expiring `rdrs`,** i.e. how often the fingerprint is re-run on re-login. Only `bkad` has direct BL callers (`ycw.Fetch d__10`); `ttt` calls it through the interface.
- **`ihs.nfci` digit-parse rules.** These decide `EnvironmentInfo.version`, e.g. whether "1.2.0" becomes 120. Confirm on a live run.
- **`lbm.Tick` gating conditions** for session open (which `rrd` flag). Not read in detail.
