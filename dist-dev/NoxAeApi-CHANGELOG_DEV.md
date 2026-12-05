# NoxAeApi — Internal Developer & Security Changelog

> **CONFIDENTIAL / DEVELOPER ONLY:** This changelog contains detailed technical implementations, internal cryptographic specifications, anti-tamper threat model updates, and architectural decisions. **NEVER expose this file to clients or public release notes.**

---

## [1.5.3-dev] - 2026-12-05 (NxGate 1.2.0-dev: verification explained in the log)

* **Library:** bundled NxGate is now `1.2.0-dev` (`pom.xml` dependency and `nxgate.enc`). Handshake protocol v2 (ephemeral ECDH + HKDF session key, signed token binding both keys, downgrade rejection) with automatic fallback to the legacy handshake on older backends.
* **`LicenseManager`:** during `verifyOnStartup()` the log now shows how verification works and the steps this very handshake performed (`[NoxAeApi][license] ...`), read from the optional `HandshakeResult#getTrace()/getProtocol()` via reflection. No keys, IVs or tokens are logged; the license key is masked.
* **Token policy:** `requireToken` is now `false` by default so this build also works with backends that do not issue signed tokens yet (the legacy signed-nonce check still applies, and a v2 downgrade is still refused). Strict mode: start the server with `-Dnxgate.requireToken=true`.
* **API unchanged:** same reflection surface (`HardenedNxGate.verifyBlocking/handshakeBlocking/isLicenseValid/startHeartbeat/shutdown/getLastResult`, `HandshakeResult` getters, `Builder`). `getRealAesKey()/getIv()/getSessionToken()` stay populated, so the cryptographic binding and `validateSessionSecurity()` work as before.
* **Not changed yet (see backend docs/PHASE3):** `EncryptedClassLoader` still writes a temp jar and `AntiTamperGuard` still sets `jdk.attach.allowAttachSelf`; both are listed there as follow-ups.

---

## [1.5.2] - 2026-11-01 (RankForge Native Integration, Currency Top 504 Remediation & Refresh Concurrency)

### 🚀 RankForge Competitive Ranking & Tier PvP Integration
* **Architecture:**
  - Implemented `RankForgeWrapper` under `utils.pluginwrappers` binding to `RankForgeAPI` with reflection/safety guard against missing classloader definitions.
  - Added full REST routing in `WebServerRoutes` and endpoint handler in `RankForgeEndpoint` (`/v1/rankforge/*`).
  - Added dual leaderboard sources `RankForgeLeaderboardSource` (`rankforge:points`) and `RankForgeKillsLeaderboardSource` (`rankforge:kills`) implementing `LeaderboardSource`.
  - Registered in `LeaderboardRegistry` with fast memory pass-through and defensive player entry lookups.
  - Added `xyz.noxlydev:RankForge:1.0.0` provided dependency in `pom.xml`, `RankForge` in `plugin.yml` softdepend, and `integrations.ranking.rankforge` config node.

### 🐛 Root cause of `504 Upstream timed out` on `GET /v1/economy/currency/{currency}/top`
The 1.5.1 cache was effectively bypassed by this endpoint. Two independent defects:
* **Cache discarded per request:** `ExcellentEconomyApi#getCurrencyTop` did `new EconomyCurrencyLeaderboardSource(economy, id)` on every call. Each new instance had an empty cache, its constructor started a warmup scan, and `getTop()` then started a second (cold-start) scan because the constructor never claimed `isRefreshing`. Net effect: 2 full `Bukkit.getOfflinePlayers()` scans per HTTP request, and N concurrent requests = 2N scans competing for main-thread ticks.
* **O(players x tick) scan:** `refreshCache()` called `getBalanceAsync(uuid, currency).join()` per player. Each call goes through `Bukkit.getScheduler().runTask(...)`, i.e. one tick (<= 50 ms) per player from an async thread. 1,000 offline players ~ 50 s, far beyond the proxy's ~15 s upstream limit. The cold-start wait (3 s) then returned `[]`.

### 🧨 Second root cause (found from production logs): offline balances never worked
`ExcellentEconomyAPI` only exposes `getBalance(Player, ExcellentCurrency)` for sync reads, which requires an ONLINE player. `findBalanceMethod` prefers a `UUID`-first overload, found none, and fell back to the `Player` one. `invokeBalance` then passed `Bukkit.getOfflinePlayer(uuid)` (an `OfflinePlayer`, not a `Player`) -> `IllegalArgumentException: argument type mismatch` for every offline player. The pre-1.5.2 `refreshCache` swallowed that with `catch (Exception ignored)`, so currency leaderboards silently contained online players only (an empty-looking board right after boot), and `GET /v1/economy/currency/{currency}/balance/{uuid}` failed the same way for offline players. This was surfaced by the new all-reads-failed guard: `IllegalStateException: All 3143 balance reads failed` at startup (no one online).
* **Fix:** `ExcellentEconomyWrapper` now binds `getBalanceAsync(UUID, ExcellentCurrency)` (`mGetBalanceAsync`, resolved by reflection; picks the overload whose 2nd param is the currency type, not the `String` ID overload). It returns `CompletableFuture<Double>`, loads the user from the DB when needed, and runs off the main thread.
* `getBalanceAsync(UUID, Currency)` prefers it and falls back to the old main-thread sync path only if the method is missing (older versions / CoinsEngine).
* `getBalancesBatch` uses it in windows of 100 in-flight futures with a shared 30 s deadline per window (no main-thread time at all). The 250-per-tick main-thread path remains only as the fallback and, for that path, only online players resolve.
* **CoinsEngine (legacy) compatibility:** the change is purely additive. `mGetBalanceAsync` is only bound when a `getBalanceAsync(UUID, <currency type>) -> CompletableFuture` exists; otherwise every code path is the pre-1.5.2 one (`findBalanceMethod` still prefers a `UUID`-first `getBalance` overload, static or instance binding unchanged, same `API_CANDIDATES`). Mutations (`set/add/remove`) are untouched. CoinsEngine's own docs for versions before the 2.8.0 rename could not be retrieved, so its exact signatures are unverified.
* **Startup diagnostics:** after binding, the wrapper logs which read mode is active - `async by UUID` / `sync by UUID` (offline players supported) or a `WARN` for `sync by Player only` (online players only). Use this line to verify CoinsEngine builds on a real server.
* Source of the signatures: ExcellentEconomy developer API docs (DeepWiki: `getBalance(Player, ...)` online-only; `getBalanceAsync(UUID, ...)` "Loads user from DB if needed"). Not verified against the shipped jar in the authoring environment.

### 🔧 Changes
* **`ExcellentEconomyApi`:** constructor now takes `LeaderboardRegistry`; `getCurrencyTop` resolves `registry.get("economy:" + id)` (404 `EXCELLENT_ECONOMY_CURRENCY_NOT_FOUND` if absent) and reuses the registered, cached source. Response shape (`uuid`, `name`, `balance`) unchanged.
* **`ApiV1Initializer`:** `LeaderboardRegistry` is now built before `ExcellentEconomyApi` (constructor ordering change only; no new dependencies).
* **`LeaderboardRegistry`:** `register`, `get`, `getAll` are `synchronized`; `getAll()` returns a defensive copy. Required because `get()` lazily registers sources and is now hit by concurrent Javalin threads (previously a plain `LinkedHashMap` mutated without a lock).
* **`ExcellentEconomyWrapper#getBalancesBatch(Collection<UUID>, Currency)`:** new. Reads balances in chunks of 250 per main-thread task (one `callSync` per chunk instead of per player). Per-account exceptions are skipped; if every read fails it throws so the caller keeps the previous ranking. Must be called off the main thread (blocks between chunks). Async window is 100; the main-thread fallback chunk is 250 (lower it, ~50, if the fallback ever shows TPS dips).
* **`EconomyCurrencyLeaderboardSource`:**
  - New `triggerRefresh()` claims `isRefreshing` via CAS and is the only way a scan starts (constructor, stale path, cold path). Eliminates duplicate scans.
  - Cold start no longer uses `Thread.sleep` polling on `ForkJoinPool.commonPool()`. Callers wait on a `pendingRefresh` future via `copy().orTimeout(10s)` (copy so a timeout cannot poison the shared future); no thread is held while waiting. Wait raised 3 s -> 10 s.
  - `pendingRefresh` is published before the task is submitted, so a cold caller never sees a stale completed future.
  - Failure handling: exceptions are logged (`Level.WARNING`) instead of swallowed; the previous `cachedEntries` is preserved; `lastFailureAt` + `RETRY_BACKOFF_MS = 30 s` stop every request from retriggering a failing scan. Missing currency is also logged and backed off.
* **`LeaderboardExecutor` (new, `utils/`):** single daemon thread `NoxAeApi-Leaderboard` for all leaderboard refreshes. Replaces `commonPool` (shared with other plugins, small on low-core hosts, could be starved by blocked waiters) and serialises scans across currencies so they never overlap. Shut down in `NoxAeApiMain#onDisable`.

### 🔧 AjLeaderboardsWrapper Architecture Fix & Dynamic Resolution Patch (2026-11-01)
* **Removed Hardcoded Fallback Placeholders:**
  - Removed all plugin-specific fallback references (such as `%rankforge_top_points_<rank>%` or `%rankforge_top_name_<rank>%`) previously introduced in `getTopEntries()` and `getEntryForPlayer()`. The wrapper now adheres strictly and solely to generic ajLeaderboards placeholders (`%ajlb_lb_<board>_<rank>_*%`).
* **`getTopEntries(boardName, limit)` Resolution Pipeline:**
  - **Name:** Tries `%ajlb_lb_<board>_<rank>_name%` -> `%ajlb_lb_<board>_<rank>_alltime_name%`.
  - **Value:** Tries `%ajlb_lb_<board>_<rank>_value%` -> `_rawvalue%` -> `_alltime_value%` -> `_alltime_rawvalue%`.
  - **UUID:** Tries `%ajlb_lb_<board>_<rank>_uuid%` -> `_alltime_uuid%` -> `PlayerLookup.resolveLocalUuid(name)` -> `Bukkit.getOfflinePlayer(name).getUniqueId()`.
* **Value Sanitization (`isInvalidResult`):**
  - Explicitly treats `-1` and `-1.0` as invalid returns from non-timed boards, preventing placeholder default error values from corrupting top entry lists.
* **`getEntryForPlayer(boardName, uuid)`:**
  - Normalized player board lookup without hardcoded hooks.

### ⚠️ Known gaps / notes
* `setBalance`/`addBalance`/`removeBalance` still go through the sync `(Player, currency, amount)` overloads and are therefore likely broken for OFFLINE players for the same reason (unverified: check ExcellentEconomyAPI for `*Async(UUID, ...)` mutation variants and bind them the same way). Pay/debit/set endpoints on offline UUIDs should be tested.
* `ExcellentEconomyAPI#topManager()` (`Optional<TopManager>`, only when ExcellentEconomy tops are enabled) holds a periodically refreshed ranking of its own. Reading it would avoid scanning every offline player entirely, but its method signatures are undocumented, so it was not used here. Worth evaluating as a future optimisation.
* `VaultEconomyLeaderboardSource` still uses `commonPool` and the old sleep-polling cold start. It reads via the Vault provider directly (no per-player tick hop), so it is not affected by the 504, but should be migrated to `LeaderboardExecutor` + `triggerRefresh()` for consistency.
* Not compiled or load-tested in the authoring environment (no Maven Central access); verify with a build and a hit on `/v1/economy/currency/{currency}/top` after a cold start and during refresh.

---

## [1.5.1] - 2026-10-27 (Leaderboard Performance & ajLB Sanitization)

### 🏎️ Economy Leaderboard Caching & 502 Timeout Remediation
* **Stale-While-Revalidate In-Memory Cache:**
  - Added non-blocking cache (`CACHE_TTL_MS = 180000`) in `EconomyCurrencyLeaderboardSource` and `EconomyApi`.
  - Replaced synchronous sequential Bukkit tick `.join()` calls across `Bukkit.getOfflinePlayers()` on every HTTP request.
  - Initial async warmup executed on source instantiation; subsequent requests served directly from RAM in $O(1)$ time ($< 0.1\text{ms}$).
  - Background asynchronous task updates cached balances every 3 minutes using `isRefreshing.compareAndSet(false, true)`, preventing race conditions and zero main thread stall.
* **Cold-Start Resilience:**
  - Added fallback timeout latch (3s) for cold start if request hits before initial warmup completes, ensuring graceful degradation.

### 🧹 ajLeaderboards Discovery Overhaul
* **Official API Hooking via `TopManager`:**
  - Removed dangerous recursive heap reflection (`inspectObjectForBoards`) that previously inspected up to depth 3 across all fields of the plugin instance.
  - Added direct reflective invocation to `us.ajg0702.leaderboards.boards.TopManager.getBoards()`.
* **Strict Board Name Sanitization:**
  - Replaced broad regex `^[a-zA-Z0-9_.-]+$` with `^[a-zA-Z0-9_]{3,64}$`.
  - Added rejection rules for dots (`.`), hyphens (`-`), colons (`:`), and pure numeric IDs.
  - Added keyword blacklist rejecting internal translation and database metadata keys (`players`, `metadata`, `cache`, `version`, `type`, `uuid`, `name`, `schema_version`, `config`, `sqlite`, `h2`, `mysql`, `default`, `time`, etc.).
  - Discovery output cached for 60 seconds (`BOARD_CACHE_TTL_MS`).

### 🏦 Vault Leaderboard Source (`economy:vault`)
* **New file:** `VaultEconomyLeaderboardSource.java`.
  - Implements `LeaderboardSource` using `EconomyWrapper` (Vault) as backend.
  - Registered in `LeaderboardRegistry` constructor as the first source when `vaultEconomy.isAvailable()`.
  - `LeaderboardRegistry` constructor signature extended with an additional `EconomyWrapper vaultEconomy` parameter; `ApiV1Initializer` updated to pass `getEconomyWrapper()`.
  - Solves the issue where `economy:money/coins/candy` returning `[]` for servers that use Vault (EssentialsX) instead of ExcellentEconomy as primary economy.

---

## [1.5.0] - 2026-10-24 (Security & Architecture Hardening)

### 🔐 Cryptographic Hardware Handshake (NxGate v2)
* **HWID-Bound Key Derivation:** Replaced legacy boolean verification (`verifyBlocking()`) with `handshakeBlocking()`.
  - Client collects hardware signature (CPU, motherboard, MAC) via `HWIDProvider`.
  - Backend masks AES-128 key with HWID hash: `MaskedKey = RawKey ^ SHA256(HWID)[0..16]`.
  - Client unmasks in RAM: `RealKey = MaskedKey ^ SHA256(HWID)[0..16]`.
* **Asymmetric Anti-Spoof Nonce:** Nonces are signed by provider's private RSA-2048 key (`signedNonce`) and validated against embedded `PUBLIC_KEY_PEM`.
* **Offline Grace Cache v2:** Cryptographic grace cache stored in `.nxgate-hwid-cache` secured with machine-specific HMAC-SHA256 signatures.

### 🛡️ Anti-Tamper Guard & Silent State Poisoning
* **Runtime JVM Pre-Flight:** Added `AntiTamperGuard.initialize()` at early `onEnable()`:
  - Sets `jdk.attach.allowAttachSelf = false` to block dynamic in-process injection.
  - Scans `ManagementFactory.getRuntimeMXBean().getInputArguments()`.
  - Flags all unauthorized `-javaagent:` and `-agentpath:` injections (whitelisting legitimate enterprise APMs: Glowroot, NewRelic, DataDog, JProfiler).
  - Flags JDWP remote debugger arguments (`jdwp`, `-agentlib:jdwp`).
* **Silent State Poisoning:** When an attack is detected, `poison(0x37)` or `poison(0x42)` mutates `attestationEntropy`.
  - No `System.exit()` or crash is triggered (denying cracker immediate feedback).
  - `coreAesKey` in RAM is bound to entropy: `coreAesKey = RealKey ^ AttestationEntropy`.
  - Attack causes `coreAesKey` to degenerate into corrupt random noise.
* **Cryptographic Session Canary:**
  - `sessionCanary = HMAC-SHA256(RealKey, SessionToken)`.
  - `validateSessionSecurity()` in `WebServer.manageAccess()` recalculates candidate canary.
  - On corruption: HTTP request is rejected with `401 Unauthorized` (`"Unauthorized key, reference the key existing in config.yml"`), perfectly mimicking a bad API key.

### 🥷 Stealth & Anti-Decompilation Camouflage
* **Console Cleansing:** Removed all references to "fingerprint", "poison", "anti-tamper", and "cryptographic core". Startup logs use standard phrases (`"Verifying license with NxGate server..."`, `"License verified successfully."`).
* **Audit Log Deception:** `AuditLogger` records poisoning failures as `"Invalid or missing key"`, preventing cracker from identifying attestation checks via `audit.log`.
* **Encrypted Core Isolation:** `HardenedNxGate` compiled library encrypted via AES-128-CBC into `src/main/resources/nxgate.enc`. Loaded dynamically via `EncryptedClassLoader` with XOR `0x5A` obfuscated key/IV.
* **ProGuard Memory Tuning:** Configured `<includeDependency>false</includeDependency>` and `<maxMemory>1024m</maxMemory>` in `pom.xml` to prevent OOM errors during bytecode obfuscation.

### 🛠️ Tooling & Build Automation
* **One-Click Release Manager (`build.ps1` & `build.bat`):**
  - Interactive menu and quick CLI flags (`-Type patch`, `-Type release`, `-Type rebuild`).
  - Automatic SemVer calculation (`1.4.9.5` -> `1.4.9.6` for patch, `1.4.9.5` -> `1.5.0` for release).
  - Updates `<version>` in `NoxAeApi/pom.xml` (automatically cascading to `plugin.yml`).
  - Auto-copies resulting obfuscated JAR to `releases/NoxAeApi-<version>.jar`.

### 📦 Client Library (`@wumx-labs/noxaeapi-sdk` v0.6.0)
* **Architecture:** Implemented unified `IntegrationsModule` consolidating 16 Spigot/Paper integration APIs.
* **Dual-Access Binding:** Instantiated all submodules on client root (`client.<name>`) as well as namespace container (`client.integrations.<name>`).
* **Request Encoding Alignment:** Strictly split JSON vs form-urlencoded endpoints matching Javalin server handlers (e.g. `PlayerPoints`, `DiscordSRV`, `MythicMobs`, and `Tab` using `ctx.bodyAsClass(Map.class)` as JSON; other endpoints utilizing form encoding).
* **Build Artifacts:** Bundled through `tsup` targeting `es2022` with declaration maps and CJS/ESM outputs.

---

## [1.4.9.5] - 2026-10-23

### 🐛 Backend & Reflection Fixes
* **Hex Provider ID Resolution:** Fixed `NxGate/backend/src/index.ts` using `hexToUserId()` instead of raw `Number()`. Resolved `NOT_FOUND` bug where hex `16777218` was failing to resolve provider ID `3`.
* **Reflection Binding:** Hardened reflection handles in `LicenseManager.java` for backward compatibility with classpath NxGate and encrypted loader.
