package xyz.noxlydev.nxgate;

import java.util.Arrays;

/**
 * Result of a cryptographic HWID handshake with NxGate.
 */
public final class HandshakeResult {

    private final boolean valid;
    private final NxGate.ValidationType status;
    private final String message;
    private final String signedNonce;
    private final String expiresAt;
    private final int gracePeriodHours;
    private final byte[] realAesKey;
    private final byte[] iv;
    private final String sessionToken;
    private final boolean grace;
    private String token;
    private byte[] contentKey;
    private String contentVersion;
    private String watermark;
    private int protocol = 1;
    private java.util.List<String> trace = java.util.Collections.emptyList();

    public HandshakeResult(
            boolean valid,
            NxGate.ValidationType status,
            String message,
            String signedNonce,
            String expiresAt,
            int gracePeriodHours,
            byte[] realAesKey,
            byte[] iv,
            String sessionToken,
            boolean grace) {
        this.valid = valid;
        this.status = status;
        this.message = message;
        this.signedNonce = signedNonce;
        this.expiresAt = expiresAt;
        this.gracePeriodHours = gracePeriodHours;
        this.realAesKey = realAesKey != null ? Arrays.copyOf(realAesKey, realAesKey.length) : null;
        this.iv = iv != null ? Arrays.copyOf(iv, iv.length) : null;
        this.sessionToken = sessionToken;
        this.grace = grace;
    }

    /** Protocol v2: content key unwrapped with the session key (never persisted by the library). */
    void setContent(byte[] key, String version, String watermark) {
        this.contentKey = key != null ? Arrays.copyOf(key, key.length) : null;
        this.contentVersion = version;
        this.watermark = watermark;
    }

    void setProtocol(int p) { this.protocol = p; }

    void setTrace(java.util.List<String> t) { this.trace = java.util.Collections.unmodifiableList(new java.util.ArrayList<String>(t)); }

    /** Protocol level that was actually used for this handshake (1 = legacy, 2 = ECDH session key). */
    public int getProtocol() { return protocol; }

    /**
     * Human-readable steps the library really performed (no secrets: no keys, IVs or tokens),
     * for logging. Empty when the result did not come from a handshake.
     */
    public java.util.List<String> getTrace() { return trace; }

    /** Content key for {@link #getContentVersion()}, or {@code null} if none was delivered. */
    public byte[] getContentKey() {
        return contentKey != null ? Arrays.copyOf(contentKey, contentKey.length) : null;
    }

    public String getContentVersion() { return contentVersion; }

    /** Per-license watermark to embed in decrypted resources so a leak can be traced. */
    public String getWatermark() { return watermark; }

    public static HandshakeResult failure(NxGate.ValidationType status, String message) {
        return new HandshakeResult(false, status, message, null, null, 0, null, null, null, false);
    }

    public boolean isValid() {
        return valid;
    }

    public NxGate.ValidationType getStatus() {
        return status;
    }

    public String getMessage() {
        return message;
    }

    public String getSignedNonce() {
        return signedNonce;
    }

    public String getExpiresAt() {
        return expiresAt;
    }

    public int getGracePeriodHours() {
        return gracePeriodHours;
    }

    public byte[] getRealAesKey() {
        return realAesKey != null ? Arrays.copyOf(realAesKey, realAesKey.length) : null;
    }

    public byte[] getIv() {
        return iv != null ? Arrays.copyOf(iv, iv.length) : null;
    }

    public String getSessionToken() {
        return sessionToken;
    }

    public String getToken() {
        return token;
    }

    void setToken(String token) {
        this.token = token;
    }

    public boolean isGrace() {
        return grace;
    }

    @Override
    public String toString() {
        return "HandshakeResult{" +
                "valid=" + valid +
                ", status=" + status +
                ", message='" + message + '\'' +
                ", isGrace=" + grace +
                ", hasKey=" + (realAesKey != null) +
                '}';
    }
}
