package xyz.noxlydev.nxgate;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.logging.Logger;

/**
 * High-level wrapper around {@link NxGate} that adds:
 *
 *   1. Automatic retry with exponential backoff (configurable).
 *   2. Offline cache holding a server-signed token (RSA, verified with the public key),
 *      bound to license + hardware. It cannot be forged or extended locally.
 *      Plugin keeps running until the token expires or {@code gracePeriodMs} after the
 *      last successful verify, even if the NxGate API becomes unreachable.
 *   3. Background heartbeat that re-verifies periodically. If the server
 *      returns a definitive negative answer (EXPIRED / NOT_ACTIVE / NOT_FOUND
 *      / LICENSE_SCOPE_FAILED), the {@code onInvalid} callback fires so the
 *      plugin can disable itself in real time.
 *   4. Tamper resistance:
 *      - cache is a signed token: moving it to another machine or license fails.
 *      - jar fingerprint sent as request metadata for server-side detection.
 *
 * Thread-safe. Designed for "fail-closed-after-grace" semantics — i.e. the
 * plugin runs while online OR within the grace window, and refuses to start
 * once the cache is stale and the server is still unreachable.
 *
 * <pre>{@code
 * HardenedNxGate gate = new HardenedNxGate.Builder()
 *     .userId("16777218")
 *     .publicKey(PUBLIC_KEY_PEM)
 *     .scope("MyPlugin")
 *     .productSlug("my-plugin-slug")
 *     .serverUrl("https://api.nxgate.noxlydev.xyz")
 *     .cacheDir(getDataFolder())
 *     .gracePeriod(24, TimeUnit.HOURS)
 *     .heartbeat(6, TimeUnit.HOURS)
 *     .retry(3, 1000)
 *     .logger(getLogger())
 *     .onRevoked(reason -> getServer().getPluginManager().disablePlugin(this))
 *     .build();
 *
 * if (!gate.verifyBlocking(licenseKey)) {
 *     getServer().getPluginManager().disablePlugin(this);
 *     return;
 * }
 * gate.startHeartbeat(() -> licenseKey);
 * }</pre>
 */
public class HardenedNxGate {

    private final String userId;
    private final String publicKey;
    private final String scope;
    private final String productSlug;
    private final String serverUrl;
    private final File cacheFile;
    private final File hwidCacheFile;
    private final long gracePeriodMs;
    private final long heartbeatMs;
    private final int retries;
    private final long backoffMs;
    private final int timeoutMs;
    private final boolean requireToken;
    private final Logger logger;
    private final Consumer<String> onRevoked;
    private final java.util.List<String> tlsPins;
    private final boolean debug;

    private volatile boolean licenseValid = false;
    private volatile NxGate.ValidationType lastResult;
    private ScheduledExecutorService heartbeat;

    private HardenedNxGate(Builder b) {
        if (b.userId == null) throw new IllegalArgumentException("userId required");
        this.userId = b.userId;
        this.publicKey = b.publicKey;
        this.scope = b.scope;
        this.productSlug = b.productSlug;
        this.serverUrl = b.serverUrl;
        this.cacheFile = new File(b.cacheDir, ".nxgate-cache");
        this.hwidCacheFile = new File(b.cacheDir, ".nxgate-hwid-cache");
        this.gracePeriodMs = b.gracePeriodMs;
        this.heartbeatMs = b.heartbeatMs;
        this.retries = b.retries;
        this.backoffMs = b.backoffMs;
        this.timeoutMs = b.timeoutMs;
        this.requireToken = b.requireToken;
        HWIDProvider.setDataDir(b.cacheDir);
        this.logger = b.logger != null ? b.logger : Logger.getLogger("NxGate");
        this.onRevoked = b.onRevoked;
        this.tlsPins = b.tlsPins;
        this.debug = b.debug;
    }

    public boolean isLicenseValid() { return licenseValid; }
    public NxGate.ValidationType getLastResult() { return lastResult; }

    /**
     * Verify synchronously. Returns true if VALID, or if a previous successful
     * verify is still within the grace window when the server is unreachable.
     */
    public boolean verifyBlocking(String licenseKey) {
        if (licenseKey == null || licenseKey.trim().isEmpty()) {
            licenseValid = false;
            lastResult = NxGate.ValidationType.NOT_FOUND;
            logger.severe("[NxGate] No license key configured.");
            return false;
        }

        NxGate gate = buildGate();

        NxGate.ValidationType result = gate.verify(licenseKey, scope, null, productSlug);
        lastResult = result;

        if (result == NxGate.ValidationType.VALID) {
            if (gate.getLastToken() != null) atomicWrite(cacheFile, gate.getLastToken());
            licenseValid = true;
            logger.info("[NxGate] License is VALID. Verified online.");
            return true;
        }

        if (result == NxGate.ValidationType.CONNECTION_ERROR || result == NxGate.ValidationType.SERVER_ERROR) {
            NxGate.TokenInfo cached = readCachedToken(licenseKey);
            if (cached != null) {
                long remH = remainingMs(cached) / TimeUnit.HOURS.toMillis(1);
                logger.warning("[NxGate] " + result + " — running in offline grace period (~" + remH + "h remaining).");
                licenseValid = true;
                return true;
            }
            logger.severe("[NxGate] No valid offline token (missing or expired). Online verification required.");
        } else {
            logger.severe("[NxGate] License INVALID: " + result);
            if (result == NxGate.ValidationType.CHALLENGE_EXPIRED) {
                logger.severe("[NxGate] Server/client clock differs by more than 5 minutes - check the system time.");
            }
            invalidateCache();
        }

        licenseValid = false;
        return false;
    }

    /**
     * Same as {@link #verifyBlocking} but runs off the calling thread, so the
     * server main thread never waits on network/retry. Callback runs on the worker thread.
     */
    public void verifyAsync(String licenseKey, Consumer<Boolean> callback) {
        Thread t = new Thread(() -> {
            boolean ok = false;
            try { ok = verifyBlocking(licenseKey); }
            catch (Throwable e) { logger.warning("[NxGate] verifyAsync error: " + e.getMessage()); }
            if (callback != null) callback.accept(ok);
        }, "NxGate-Verify");
        t.setDaemon(true);
        t.start();
    }

    /**
     * Perform synchronous hardware-bound cryptographic handshake.
     * Returns a valid {@link HandshakeResult} containing the derived AES key if successful,
     * or uses cached keys if running within the grace window during server outage.
     */
    public HandshakeResult handshakeBlocking(String licenseKey) {
        if (licenseKey == null || licenseKey.trim().isEmpty()) {
            licenseValid = false;
            lastResult = NxGate.ValidationType.NOT_FOUND;
            logger.severe("[NxGate] No license key configured for handshake.");
            return HandshakeResult.failure(NxGate.ValidationType.NOT_FOUND, "Missing license key");
        }

        NxGate gate = buildGate();
        HandshakeResult result = gate.handshake(licenseKey, productSlug, scope);
        lastResult = result.getStatus();

        if (result.isValid()) {
            writeHwidCache(result);
            licenseValid = true;
            logger.info("[NxGate] Handshake SUCCESS. Cryptographic core bound to HWID.");
            return result;
        }

        if (result.getStatus() == NxGate.ValidationType.CONNECTION_ERROR || result.getStatus() == NxGate.ValidationType.SERVER_ERROR) {
            HandshakeResult cached = readHwidCache(licenseKey);
            if (cached != null) {
                logger.warning("[NxGate] " + result.getStatus() + " — running handshake in offline grace period.");
                licenseValid = true;
                return cached;
            } else {
                logger.severe("[NxGate] No valid offline cryptographic cache. Cannot start core.");
            }
        } else {
            logger.severe("[NxGate] Handshake INVALID: " + result.getStatus() + " (" + result.getMessage() + ")");
            invalidateHwidCache();
        }

        licenseValid = false;
        return result;
    }

    /** Begin background re-verification at the configured interval. Idempotent. */
    public synchronized void startHeartbeat(Supplier<String> licenseKeySupplier) {
        if (heartbeat != null) return;
        heartbeat = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "NxGate-Heartbeat");
            t.setDaemon(true);
            return t;
        });
        heartbeat.scheduleAtFixedRate(() -> {
            try {
                NxGate gate = buildGate();

                String key = licenseKeySupplier.get();
                NxGate.ValidationType r = gate.verify(key, scope, null, productSlug);
                lastResult = r;
                if (r == NxGate.ValidationType.VALID) {
                    if (gate.getLastToken() != null) atomicWrite(cacheFile, gate.getLastToken());
                    licenseValid = true;
                } else if (r != NxGate.ValidationType.CONNECTION_ERROR && r != NxGate.ValidationType.SERVER_ERROR) {
                    licenseValid = false;
                    invalidateCache();
                    if (onRevoked != null) onRevoked.accept(r.toString());
                } else if (readCachedToken(key) == null) {
                    // transient error AND offline grace is over: fail closed.
                    licenseValid = false;
                    logger.severe("[NxGate] Offline grace expired during heartbeat.");
                    if (onRevoked != null) onRevoked.accept("OFFLINE_GRACE_EXPIRED");
                }
            } catch (Throwable t) {
                logger.warning("[NxGate] Heartbeat error: " + t.getMessage());
            }
        }, heartbeatMs, heartbeatMs, TimeUnit.MILLISECONDS);
    }

    public synchronized void shutdown() {
        if (heartbeat != null) { heartbeat.shutdownNow(); heartbeat = null; }
    }

    // ---- Signed-token cache ----

    private NxGate buildGate() {
        NxGate g = new NxGate(userId, publicKey)
                .setValidationServer(serverUrl)
                .withRetry(retries, backoffMs)
                .withTimeout(timeoutMs, timeoutMs)
                .requireToken(requireToken)
                .withMetadataAugmentation(true);
        if (tlsPins != null && !tlsPins.isEmpty()) g.withTlsPinning(tlsPins);
        if (debug) g.debug();
        return g;
    }

    /** Returns the cached token's claims if signature, binding and freshness all check out. */
    private NxGate.TokenInfo checkToken(String token, String licenseKey, String why) {
        NxGate.TokenInfo info = buildGate().parseToken(token);
        if (info == null) {
            logger.warning("[NxGate] " + why + ": invalid signature - ignoring.");
            return null;
        }
        if (!info.matches(licenseKey, scope, productSlug, HWIDProvider.getHWID())) {
            logger.warning("[NxGate] " + why + ": belongs to another license/machine - ignoring.");
            return null;
        }
        if (!info.isFresh(System.currentTimeMillis(), gracePeriodMs)) {
            logger.warning("[NxGate] " + why + ": expired.");
            return null;
        }
        return info;
    }

    private NxGate.TokenInfo readCachedToken(String licenseKey) {
        try {
            if (licenseKey == null || !cacheFile.exists()) return null;
            if (cacheFile.length() > 4096) {
                logger.warning("[NxGate] Cache file unexpectedly large - ignoring.");
                return null;
            }
            String token = new String(Files.readAllBytes(cacheFile.toPath()), StandardCharsets.UTF_8).trim();
            return checkToken(token, licenseKey, "Offline token");
        } catch (Exception e) {
            return null;
        }
    }

    private long remainingMs(NxGate.TokenInfo t) {
        long now = System.currentTimeMillis();
        return Math.max(0L, Math.min(t.expiresAt - now, t.issuedAt + gracePeriodMs - now));
    }

    private void atomicWrite(File target, String content) {
        try {
            File dir = target.getAbsoluteFile().getParentFile();
            if (dir != null) dir.mkdirs();
            File tmp = new File(dir, target.getName() + ".tmp");
            Files.write(tmp.toPath(), content.getBytes(StandardCharsets.UTF_8));
            try {
                Files.move(tmp.toPath(), target.toPath(),
                        java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                        java.nio.file.StandardCopyOption.ATOMIC_MOVE);
            } catch (java.nio.file.AtomicMoveNotSupportedException e) {
                Files.move(tmp.toPath(), target.toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (Exception e) {
            logger.warning("[NxGate] Could not write cache: " + e.getMessage());
        }
    }

    private void invalidateCache() {
        try { if (cacheFile.exists()) cacheFile.delete(); } catch (Exception ignored) {}
    }

    // Handshake cache: signed token + key material. Validity is decided by the token
    // (signed, hardware-bound, expiring), so editing timestamps in the file gains nothing.
    private void writeHwidCache(HandshakeResult res) {
        if (res.getRealAesKey() == null || res.getIv() == null || res.getToken() == null) return;
        String sessionToken = res.getSessionToken() != null ? res.getSessionToken() : "";
        atomicWrite(hwidCacheFile, res.getToken() + "|" + NxGate.toHex(res.getRealAesKey()) + "|"
                + NxGate.toHex(res.getIv()) + "|" + sessionToken);
    }

    private HandshakeResult readHwidCache(String licenseKey) {
        try {
            if (!hwidCacheFile.exists()) return null;
            if (hwidCacheFile.length() > 8192) {
                logger.warning("[NxGate] HWID cache file unexpectedly large - ignoring.");
                return null;
            }
            String content = new String(Files.readAllBytes(hwidCacheFile.toPath()), StandardCharsets.UTF_8).trim();
            String[] p = content.split("\\|", -1);
            if (p.length != 4) return null;
            NxGate.TokenInfo info = checkToken(p[0], licenseKey, "HWID token");
            if (info == null) return null;

            HandshakeResult r = new HandshakeResult(
                true,
                NxGate.ValidationType.VALID,
                "Loaded from valid offline HWID cache",
                null,
                null,
                (int) TimeUnit.MILLISECONDS.toHours(remainingMs(info)),
                NxGate.fromHex(p[1]),
                NxGate.fromHex(p[2]),
                p[3],
                true
            );
            r.setToken(p[0]);
            return r;
        } catch (Exception e) {
            return null;
        }
    }

    private void invalidateHwidCache() {
        try { if (hwidCacheFile.exists()) hwidCacheFile.delete(); } catch (Exception ignored) {}
    }

    // ---- Builder ----

    public static class Builder {
        private String userId;
        private String publicKey;
        private String scope;
        private String productSlug;
        private String serverUrl = "https://api.nxgate.noxlydev.xyz";
        private File cacheDir = new File(".");
        private long gracePeriodMs = TimeUnit.HOURS.toMillis(24);
        private long heartbeatMs = TimeUnit.HOURS.toMillis(6);
        private int retries = 3;
        private long backoffMs = 1000L;
        private int timeoutMs = 5000;
        private boolean requireToken = true;
        private Logger logger;
        private Consumer<String> onRevoked;
        private java.util.List<String> tlsPins;
        private boolean debug = false;

        public Builder userId(String v) { this.userId = v; return this; }
        public Builder publicKey(String v) { this.publicKey = v; return this; }
        public Builder scope(String v) { this.scope = v; return this; }
        public Builder productSlug(String v) { this.productSlug = v; return this; }
        public Builder serverUrl(String v) { this.serverUrl = v; return this; }
        public Builder cacheDir(File v) { this.cacheDir = v; return this; }
        public Builder gracePeriod(long amt, TimeUnit unit) { this.gracePeriodMs = unit.toMillis(amt); return this; }
        public Builder heartbeat(long amt, TimeUnit unit) { this.heartbeatMs = unit.toMillis(amt); return this; }
        public Builder retry(int attempts, long backoffMs) { this.retries = attempts; this.backoffMs = backoffMs; return this; }
        public Builder timeout(int ms) { this.timeoutMs = ms; return this; }
        /** Default true. Set false only while the server does not issue signed tokens yet. */
        public Builder requireToken(boolean v) { this.requireToken = v; return this; }
        public Builder logger(Logger v) { this.logger = v; return this; }
        public Builder onRevoked(Consumer<String> v) { this.onRevoked = v; return this; }
        public Builder tlsPins(java.util.List<String> v) { this.tlsPins = v; return this; }
        public Builder debug() { this.debug = true; return this; }

        public HardenedNxGate build() { return new HardenedNxGate(this); }
    }
}