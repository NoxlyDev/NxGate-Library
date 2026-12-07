package xyz.noxlydev.nxgate;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.UnsupportedEncodingException;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * A Java wrapper for communicating with NxGate - supports cloud and self-hosted setups.
 */
public class NxGate {

    // URL di-encode dengan XOR 0x42 agar tidak terbaca di decompiler/strings tool
    // https://api.nxgate.noxlydev.xyz → XOR setiap byte dengan 0x42
    private static final byte[] DEFAULT_SERVER_ENC = {
        0x2a,0x2b,0x2b,0x27,0x71,0x77,0x77,0x27,0x31,0x23,0x67,
        0x3e,0x33,0x22,0x27,0x31,0x6e,0x3c,0x33,0x3b,0x37,0x33,
        0x35,0x2c,0x33,0x35,0x6e,0x79,0x3b,0x3f
    };

    private static String getDefaultServer() {
        StringBuilder sb = new StringBuilder();
        for (byte b : DEFAULT_SERVER_ENC) sb.append((char)(b ^ 0x42));
        return sb.toString();
    }

    private static final String LIB_VERSION = "nxgate/1.0.11";

    private String userId;
    private String publicRsaKey;
    private String validationServer = getDefaultServer();
    private boolean useChallenges = false;
    private boolean debug = false;

    private int maxAttempts = 1;
    private long initialBackoffMs = 1000L;
    private int connectTimeoutMs = 10000;
    private int readTimeoutMs = 10000;
    private boolean augmentMetadata = false;
    private java.util.List<String> pinnedSha256 = null;

    public NxGate(String userId) {
        this.userId = userId;
    }

    public NxGate(String userId, String publicRsaKey) {
        this.userId = userId;
        this.publicRsaKey = publicRsaKey;
        this.useChallenges = true;
    }

    public NxGate setPublicRsaKey(String publicRsaKey) {
        this.publicRsaKey = publicRsaKey;
        return this;
    }

    public NxGate setValidationServer(String validationServer) {
        this.validationServer = validationServer;
        return this;
    }

    public NxGate useChallenges() {
        useChallenges = true;
        return this;
    }

    public NxGate debug() {
        debug = true;
        return this;
    }

    public NxGate withRetry(int attempts, long backoffMs) {
        this.maxAttempts = Math.max(1, attempts);
        this.initialBackoffMs = Math.max(0, backoffMs);
        return this;
    }

    public NxGate withTimeout(int connectMs, int readMs) {
        this.connectTimeoutMs = connectMs;
        this.readTimeoutMs = readMs;
        return this;
    }

    public NxGate withMetadataAugmentation(boolean enable) {
        this.augmentMetadata = enable;
        return this;
    }

    public NxGate withTlsPinning(java.util.List<String> sha256Fingerprints) {
        this.pinnedSha256 = sha256Fingerprints;
        return this;
    }

    // ---- verify overloads ----

    public ValidationType verify(String licenseKey) {
        return verify(licenseKey, null, null, null);
    }

    public ValidationType verify(String licenseKey, String scope) {
        return verify(licenseKey, scope, null, null);
    }

    public ValidationType verify(String licenseKey, String scope, String metadata) {
        return verify(licenseKey, scope, metadata, null);
    }

    /**
     * Verify a license key with scope, metadata, and product slug.
     *
     * @param licenseKey  The license key to verify.
     * @param scope       The scope to verify against (nullable).
     * @param metadata    Metadata to associate with the request (nullable).
     * @param productSlug The product slug this license should be restricted to (nullable).
     *                    If the license is not assigned to this product, server returns PRODUCT_MISMATCH.
     * @return The validation result.
     */
    public ValidationType verify(String licenseKey, String scope, String metadata, String productSlug) {
        if (augmentMetadata) {
            String aug = "machineFp=" + Fingerprints.machine() + ";jarFp=" + Fingerprints.callerJar();
            metadata = (metadata == null || metadata.isEmpty()) ? aug : (metadata + ";" + aug);
        }

        long backoff = initialBackoffMs;
        ValidationType last = ValidationType.CONNECTION_ERROR;
        for (int attempt = 1; attempt <= maxAttempts; attempt++) {
            last = verifyOnce(licenseKey, scope, metadata, productSlug);
            if (last != ValidationType.CONNECTION_ERROR && last != ValidationType.SERVER_ERROR) {
                return last;
            }
            if (attempt < maxAttempts) {
                try { Thread.sleep(backoff); } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return last;
                }
                backoff *= 3;
            }
        }
        return last;
    }

    private ValidationType verifyOnce(String licenseKey, String scope, String metadata, String productSlug) {
        try {
            String challenge = this.useChallenges
                    ? System.currentTimeMillis() + "-" + java.util.UUID.randomUUID()
                    : null;
            JSONObject response = requestServer(buildUrl(licenseKey, scope, metadata, challenge, productSlug));

            if (response.has("error") || !response.has("result")) {
                if (debug) System.out.println("[NxGate] Error: " + response.optString("error", "no result"));
                return ValidationType.SERVER_ERROR;
            }

            if (response.has("valid") && !response.getBoolean("valid")) {
                ValidationType result = ValidationType.valueOf(response.getString("result"));
                return result == ValidationType.VALID ? ValidationType.SERVER_ERROR : result;
            }

            if (useChallenges) {
                if (!response.has("signedChallenge")) {
                    if (debug) System.out.println("[NxGate] No signed challenge in response");
                    return ValidationType.FAILED_CHALLENGE;
                }
                if (!verifyChallenge(challenge, response.getString("signedChallenge"))) {
                    if (debug) System.out.println("[NxGate] Challenge verification failed");
                    return ValidationType.FAILED_CHALLENGE;
                }
            }

            return ValidationType.valueOf(response.getString("result"));
        } catch (IOException e) {
            if (debug) e.printStackTrace();
            return ValidationType.CONNECTION_ERROR;
        }
    }

    // ---- verifySimple overloads ----

    public boolean verifySimple(String licenseKey) {
        return verify(licenseKey) == ValidationType.VALID;
    }

    public boolean verifySimple(String licenseKey, String scope) {
        return verify(licenseKey, scope) == ValidationType.VALID;
    }

    public boolean verifySimple(String licenseKey, String scope, String metadata) {
        return verify(licenseKey, scope, metadata) == ValidationType.VALID;
    }

    /**
     * Verify a license key and return true if VALID.
     *
     * @param licenseKey  The license key to verify.
     * @param scope       The scope to verify against (nullable).
     * @param metadata    Metadata to associate with the request (nullable).
     * @param productSlug The product slug to restrict verification to (nullable).
     * @return True if the license key is valid.
     */
    public boolean verifySimple(String licenseKey, String scope, String metadata, String productSlug) {
        return verify(licenseKey, scope, metadata, productSlug) == ValidationType.VALID;
    }

    // ---- Cryptographic HWID Handshake (v2) ----

    /**
     * Perform cryptographic hardware-bound handshake.
     * Derives real AES key using client HWID XOR masked server payload.
     */
    public HandshakeResult handshake(String licenseKey, String productSlug, String scope) {
        if (licenseKey == null || licenseKey.trim().isEmpty()) {
            return HandshakeResult.failure(ValidationType.NOT_FOUND, "License key is required");
        }

        String hwid = HWIDProvider.getHWID();
        String nonce = System.currentTimeMillis() + ":" + java.util.UUID.randomUUID().toString();

        long backoff = initialBackoffMs;
        HandshakeResult last = HandshakeResult.failure(ValidationType.CONNECTION_ERROR, "Connection error");

        for (int attempt = 1; attempt <= maxAttempts; attempt++) {
            last = handshakeOnce(licenseKey, productSlug, scope, hwid, nonce);
            if (last.getStatus() != ValidationType.CONNECTION_ERROR && last.getStatus() != ValidationType.SERVER_ERROR) {
                return last;
            }
            if (attempt < maxAttempts) {
                try {
                    Thread.sleep(backoff);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return last;
                }
                backoff *= 3;
            }
        }
        return last;
    }

    private HandshakeResult handshakeOnce(String licenseKey, String productSlug, String scope, String hwid, String nonce) {
        try {
            String urlStr = validationServer + "/license/" + userId + "/" + licenseKey + "/handshake";
            JSONObject body = new JSONObject();
            body.put("hwid", hwid);
            body.put("nonce", nonce);
            if (productSlug != null) body.put("productSlug", productSlug);
            if (scope != null) body.put("scope", scope);
            body.put("clientVersion", LIB_VERSION);

            JSONObject meta = new JSONObject();
            meta.put("os", System.getProperty("os.name"));
            meta.put("arch", System.getProperty("os.arch"));
            body.put("metadata", meta);

            JSONObject resp = postJsonServer(urlStr, body);
            if (resp == null) {
                return HandshakeResult.failure(ValidationType.SERVER_ERROR, "Empty server response");
            }

            String statusStr = resp.optString("status", resp.optString("result", "SERVER_ERROR"));
            ValidationType status;
            try {
                status = ValidationType.valueOf(statusStr);
            } catch (Exception e) {
                status = ValidationType.SERVER_ERROR;
            }

            if (status != ValidationType.VALID) {
                return HandshakeResult.failure(status, resp.optString("message", "Validation failed: " + status));
            }

            // Verify RSA signed nonce if public key configured
            if (publicRsaKey != null && !publicRsaKey.isEmpty()) {
                String signedNonce = resp.optString("signedNonce", null);
                if (signedNonce == null || !verifyChallenge(nonce, signedNonce)) {
                    if (debug) System.out.println("[NxGate] Handshake signed nonce verification failed!");
                    return HandshakeResult.failure(ValidationType.FAILED_CHALLENGE, "Nonce signature mismatch");
                }
            }

            // Unmask crypto payload
            JSONObject crypto = resp.optJSONObject("cryptoPayload");
            if (crypto == null || !crypto.has("hwidMaskedKey") || !crypto.has("iv")) {
                return HandshakeResult.failure(ValidationType.SERVER_ERROR, "Missing crypto payload");
            }

            String maskedHex = crypto.getString("hwidMaskedKey");
            String ivHex = crypto.getString("iv");
            String sessionToken = crypto.optString("sessionToken", "");

            byte[] hwidDigest = HWIDProvider.getHWIDBytes();
            byte[] maskedBytes = fromHex(maskedHex);
            if (maskedBytes.length != 16) {
                return HandshakeResult.failure(ValidationType.SERVER_ERROR, "Invalid masked key length");
            }

            byte[] realKey = new byte[16];
            for (int i = 0; i < 16; i++) {
                realKey[i] = (byte) (maskedBytes[i] ^ hwidDigest[i]);
            }

            byte[] ivBytes = fromHex(ivHex);
            String expiresAt = resp.optString("expiresAt", null);
            int graceHours = resp.optInt("gracePeriodHours", 48);

            return new HandshakeResult(
                true,
                ValidationType.VALID,
                resp.optString("message", "Handshake success"),
                resp.optString("signedNonce", null),
                expiresAt,
                graceHours,
                realKey,
                ivBytes,
                sessionToken,
                false
            );
        } catch (IOException e) {
            if (debug) e.printStackTrace();
            return HandshakeResult.failure(ValidationType.CONNECTION_ERROR, e.getMessage());
        } catch (Exception e) {
            if (debug) e.printStackTrace();
            return HandshakeResult.failure(ValidationType.SERVER_ERROR, e.getMessage());
        }
    }

    private void applyTlsPinningIfNeeded(HttpURLConnection con) throws IOException {
        if (pinnedSha256 != null && !pinnedSha256.isEmpty() && con instanceof javax.net.ssl.HttpsURLConnection) {
            try {
                javax.net.ssl.HttpsURLConnection https = (javax.net.ssl.HttpsURLConnection) con;
                https.connect();
                java.security.cert.Certificate[] certs = https.getServerCertificates();
                if (certs.length == 0) throw new IOException("no server certs");
                byte[] sha = java.security.MessageDigest.getInstance("SHA-256").digest(certs[0].getEncoded());
                String hex = toHex(sha);
                boolean ok = false;
                for (String pin : pinnedSha256) {
                    if (pin.replace(":", "").equalsIgnoreCase(hex)) { ok = true; break; }
                }
                if (!ok) {
                    if (debug) System.out.println("[NxGate] TLS pin mismatch. Got " + hex);
                    con.disconnect();
                    throw new IOException("TLS pin mismatch");
                }
            } catch (java.security.GeneralSecurityException gse) {
                con.disconnect();
                throw new IOException(gse);
            }
        }
    }

    private JSONObject postJsonServer(String urlStr, JSONObject payload) throws IOException {
        URL url = new URL(urlStr);
        HttpURLConnection con = (HttpURLConnection) url.openConnection();
        con.setRequestMethod("POST");
        con.setRequestProperty("User-Agent", LIB_VERSION);
        con.setRequestProperty("X-NxGate-Client", LIB_VERSION);
        con.setRequestProperty("Content-Type", "application/json; charset=UTF-8");
        con.setRequestProperty("Accept", "application/json");
        con.setDoOutput(true);
        con.setConnectTimeout(connectTimeoutMs);
        con.setReadTimeout(readTimeoutMs);

        applyTlsPinningIfNeeded(con);

        byte[] input = payload.toString().getBytes(StandardCharsets.UTF_8);
        try (java.io.OutputStream os = con.getOutputStream()) {
            os.write(input, 0, input.length);
        }

        int code = con.getResponseCode();
        java.io.InputStream is = (code >= 200 && code < 400) ? con.getInputStream() : con.getErrorStream();
        if (is == null) {
            return null;
        }

        try (BufferedReader in = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = in.readLine()) != null) sb.append(line);
            String body = sb.toString();
            if (debug) System.out.println("[NxGate] Handshake Response (" + code + "): " + body);
            return new JSONObject(body);
        }
    }

    public static byte[] fromHex(String hex) {
        if (hex == null || (hex.length() % 2) != 0) return new byte[0];
        int len = hex.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            data[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                                 + Character.digit(hex.charAt(i + 1), 16));
        }
        return data;
    }

    // ---- Internals ----

    private String buildUrl(String licenseKey, String scope, String metadata, String challenge, String productSlug)
            throws UnsupportedEncodingException {
        StringBuilder qs = new StringBuilder();
        if (metadata != null) {
            qs.append("?metadata=").append(URLEncoder.encode(metadata, StandardCharsets.UTF_8.name()));
        }
        if (scope != null) {
            qs.append(qs.length() == 0 ? "?" : "&")
              .append("scope=").append(URLEncoder.encode(scope, StandardCharsets.UTF_8.name()));
        }
        if (productSlug != null) {
            qs.append(qs.length() == 0 ? "?" : "&")
              .append("productSlug=").append(URLEncoder.encode(productSlug, StandardCharsets.UTF_8.name()));
        }
        if (useChallenges && challenge != null) {
            qs.append(qs.length() == 0 ? "?" : "&")
              .append("challenge=").append(URLEncoder.encode(challenge, StandardCharsets.UTF_8.name()));
        }
        return validationServer + "/license/" + userId + "/" + licenseKey + "/verify" + qs;
    }

    private JSONObject requestServer(String urlStr) throws IOException {
        URL url = new URL(urlStr);
        HttpURLConnection con = (HttpURLConnection) url.openConnection();
        con.setRequestMethod("GET");
        con.setRequestProperty("User-Agent", LIB_VERSION);
        con.setRequestProperty("X-NxGate-Client", LIB_VERSION);
        con.setConnectTimeout(connectTimeoutMs);
        con.setReadTimeout(readTimeoutMs);

        if (pinnedSha256 != null && !pinnedSha256.isEmpty() && con instanceof javax.net.ssl.HttpsURLConnection) {
            try {
                javax.net.ssl.HttpsURLConnection https = (javax.net.ssl.HttpsURLConnection) con;
                https.connect();
                java.security.cert.Certificate[] certs = https.getServerCertificates();
                if (certs.length == 0) throw new IOException("no server certs");
                byte[] sha = java.security.MessageDigest.getInstance("SHA-256").digest(certs[0].getEncoded());
                String hex = toHex(sha);
                boolean ok = false;
                for (String pin : pinnedSha256) {
                    if (pin.replace(":", "").equalsIgnoreCase(hex)) { ok = true; break; }
                }
                if (!ok) {
                    if (debug) System.out.println("[NxGate] TLS pin mismatch. Got " + hex);
                    con.disconnect();
                    throw new IOException("TLS pin mismatch");
                }
            } catch (java.security.GeneralSecurityException gse) {
                con.disconnect();
                throw new IOException(gse);
            }
        }

        int responseCode = con.getResponseCode();
        if (debug) {
            System.out.println("[NxGate] Sending request to URL : " + urlStr);
            System.out.println("[NxGate] Response Code : " + responseCode);
        }

        try (BufferedReader in = new BufferedReader(new InputStreamReader(con.getInputStream()))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = in.readLine()) != null) sb.append(line);
            String body = sb.toString();
            if (debug) System.out.println("[NxGate] Response: " + body);
            return new JSONObject(body);
        }
    }

    private boolean verifyChallenge(String challenge, String signedChallengeBase64) {
        try {
            String pemHeader = "-----BEGIN PUBLIC KEY-----";
            String pemFooter = "-----END PUBLIC KEY-----";
            String base64PublicKey = this.publicRsaKey
                    .replace(pemHeader, "").replace(pemFooter, "").replaceAll("\\s+", "");
            byte[] publicKeyBytes = Base64.getDecoder().decode(base64PublicKey);
            X509EncodedKeySpec keySpec = new X509EncodedKeySpec(publicKeyBytes);
            KeyFactory keyFactory = KeyFactory.getInstance("RSA");
            PublicKey publicKey = keyFactory.generatePublic(keySpec);

            byte[] signatureBytes = Base64.getDecoder().decode(signedChallengeBase64);
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initVerify(publicKey);
            signature.update(challenge.getBytes(StandardCharsets.UTF_8));
            return signature.verify(signatureBytes);
        } catch (Exception e) {
            if (debug) e.printStackTrace();
            return false;
        }
    }

    static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }

    public enum ValidationType {

        VALID(true), NOT_FOUND, NOT_ACTIVE, EXPIRED, LICENSE_SCOPE_FAILED,
        IP_LIMIT_EXCEEDED, RATE_LIMIT_EXCEEDED, PRODUCT_MISMATCH,
        FAILED_CHALLENGE, SERVER_ERROR, CONNECTION_ERROR;

        private final boolean valid;

        ValidationType(boolean valid) { this.valid = valid; }
        ValidationType() { this(false); }

        public boolean isValid() { return valid; }
    }
}
