# Changelog — NxGate Library

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [1.2.0] — 2026-11-24

### Added (Fase 3, unreleased)
- Protocol v2 handshake (default on, `proto2(false)` for legacy only): per-attempt nonce and ephemeral EC P-256 key, ECDH + HKDF-SHA256 session key, verification that the signed token binds our `cpk` and the server `spk`, downgrade rejection. `HandshakeResult.getRealAesKey()/getIv()/getSessionToken()` stay populated (derived from the session key) so the NoxAeApi reflection contract holds.
- `contentVersion(String)`: unwraps the content key (`getContentKey()`, `getContentVersion()`, `getWatermark()`); `SecureContent` decrypts `NXC1` blobs in memory and loads classes without temp files. Heap dumps of a running server still expose plaintext; see backend docs.
- `requireProto2(boolean)` for strict mode after all backends are upgraded.
- Fix: the handshake nonce is generated per retry attempt.

Requires a NxGate backend that issues signed tokens (see backend changelog). With an older backend use `HardenedNxGate.Builder#requireToken(false)`.

### Token format (final, supersedes the earlier 1.2.0 draft)
- Tokens are `b64url(header).b64url(claims).b64url(signature)`; header `{"alg":"RS256","kid":"<id>","typ":"NXG"}`, claims `v:2`. The signature covers `header.claims`. Only `RS256` is accepted. Requires the matching backend (token v2); an older token-capable dev backend must be updated together.
- Requests carry `X-NxGate-Client: nxgate/1.2.0` and `X-NxGate-Proto: 2`. With `proto: 2` the backend also enforces the 5-minute age of `timestamp-UUID` challenges.

### Fixed
- Handshake key unmasking used the raw HWID digest while the server masks with SHA-256 of the HWID string, so the recovered key was wrong. It now uses the server's rule (golden vector in `src/test/contract`).

### Added
- Contract check for reflection-only plugins (`src/test/contract/ReflectionContractCheck.java`): every class, method and signature NoxAeApi uses must exist; passes on 1.0.10 and 1.2.0.
- Signed-token verification: `NxGate#parseToken`, `NxGate.TokenInfo`, `NxGate#requireToken(boolean)`, `NxGate#getLastToken()`. Tokens are RSA-verified with the public key and bound to license, scope, product, hardware and nonce.
- `HardenedNxGate.Builder#requireToken(boolean)` (default `true`) and `#timeout(int)` (default 5000 ms).
- `HardenedNxGate#verifyAsync(licenseKey, callback)` to verify off the calling thread.
- `HWIDProvider#setDataDir(File)`: persistent generated machine id (`.nxgate-id`) for containers without a platform id (Docker/Pterodactyl).
- `ValidationType.CHALLENGE_EXPIRED`, `BLACKLISTED`, `DENIED`.
- `HandshakeResult#getToken()`.

### Changed
- Offline cache is now a server-signed token instead of an HMAC keyed from local data, so it can no longer be forged or extended locally. Cache file format changed: existing caches are ignored and one online verification is required after upgrading.
- Handshake cache validity is decided by the signed token; key material is no longer protected by a locally derivable HMAC.
- Heartbeat now fails closed (`onRevoked("OFFLINE_GRACE_EXPIRED")`) when the server is unreachable and the offline token has expired.
- Verify sends the hardware id so the token can be bound to it.
- TLS pinning accepts the SPKI (public key) SHA-256 as well as the legacy leaf-certificate hash; the pinning code exists once.
- `HWIDProvider`/`Fingerprints.machine()` no longer use CPU count, `user.home`, hostname or the first-seen MAC; the lowest real MAC is used, `user.name` only as a last resort. HWID values change once.
- Cache files are written atomically; external commands (`reg`, `ioreg`) have a 3 s timeout; public key is parsed once; responses are capped at 64 KB; debug output no longer prints response bodies.

### Fixed
- Unknown/new server statuses (e.g. `CHALLENGE_EXPIRED`, `RATE_LIMITED`) threw or were mapped to `SERVER_ERROR` (which granted offline grace). Status parsing no longer throws; `RATE_LIMITED` and `IP_LIMIT_REACHED` map to `RATE_LIMIT_EXCEEDED` and `IP_LIMIT_EXCEEDED`.
- HTTP 403/429 on verify were reported as `CONNECTION_ERROR` and received offline grace. Error bodies are now read and rejected; only 5xx stays transient. Non-JSON 4xx bodies map to `DENIED`.
- Handshake no longer succeeds without a public key (it used to skip signature verification).
- HTTP redirects are no longer followed.
- Retry sleeps blocked the calling thread for tens of seconds; default timeout lowered and `verifyAsync` added.
