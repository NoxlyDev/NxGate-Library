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

    private static final String LIB_VERSION = "nxgate/1.2.0-dev";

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
    private boolean requireToken = false;
    private boolean proto2 = true;
    private boolean requireProto2 = false;
    private String contentVersion = null;
    private java.util.List<String> pinnedSha256 = null;
    private volatile PublicKey parsedPublicKey;
    private volatile String lastToken;
    private volatile TokenInfo lastTokenInfo;
    private static final int MAX_RESPONSE_BYTES = 64 * 1024;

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
        this.parsedPublicKey = null;
        return this;
    }

    /**
     * Reject servers that do not return a signed token (blocks downgrade to the
     * legacy nonce-only signature, which can be relayed by a fake server).
     */
    /** Announce protocol v2 (default true). Set false to talk the legacy protocol only. */
    public NxGate proto2(boolean enable) { this.proto2 = enable; return this; }

    /** Refuse legacy handshake answers (default false: an older backend without v2 still works). */
    public NxGate requireProto2(boolean enable) { this.requireProto2 = enable; return this; }

    /** Ask the backend for the content key of this plugin version during the handshake. */
    public NxGate contentVersion(String version) { this.contentVersion = version; return this; }

    public NxGate requireToken(boolean enable) {
        this.requireToken = enable;
        return this;
    }

    /** Signed token from the last successful verify/handshake (null if none). */
    public String getLastToken() { return lastToken; }
    public TokenInfo getLastTokenInfo() { return lastTokenInfo; }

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

            if (!response.has("result") && response.has("status")) {
                return parseStatus(response.getString("status"));
            }

            if (response.has("error") || !response.has("result")) {
                if (debug) System.out.println("[NxGate] Error: " + response.optString("error", "no result"));
                return ValidationType.SERVER_ERROR;
            }

            if (response.has("valid") && !response.getBoolean("valid")) {
                ValidationType result = parseStatus(response.getString("result"));
                return result == ValidationType.VALID ? ValidationType.SERVER_ERROR : result;
            }

            if (useChallenges) {
                String tok = response.optString("token", null);
                if (tok != null && !tok.isEmpty()) {
                    TokenInfo info = parseToken(tok);
                    if (info == null || !info.matches(licenseKey, scope, productSlug, HWIDProvider.getHWID())
                            || !challenge.equals(info.nonce)) {
                        if (debug) System.out.println("[NxGate] Token verification failed");
                        return ValidationType.FAILED_CHALLENGE;
                    }
                    this.lastToken = tok;
                    this.lastTokenInfo = info;
                } else if (requireToken) {
                    if (debug) System.out.println("[NxGate] Server returned no signed token");
                    return ValidationType.FAILED_CHALLENGE;
                } else {
                    if (!response.has("signedChallenge")) {
                        if (debug) System.out.println("[NxGate] No signed challenge in response");
                        return ValidationType.FAILED_CHALLENGE;
                    }
                    if (!verifyChallenge(challenge, response.getString("signedChallenge"))) {
                        if (debug) System.out.println("[NxGate] Challenge verification failed");
                        return ValidationType.FAILED_CHALLENGE;
                    }
                }
            }

            return parseStatus(response.getString("result"));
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
        long backoff = initialBackoffMs;
        HandshakeResult last = HandshakeResult.failure(ValidationType.CONNECTION_ERROR, "Connection error");

        for (int attempt = 1; attempt <= maxAttempts; attempt++) {
            // A fresh nonce (and ephemeral key) per attempt: a retry is never a replay.
            String nonce = System.currentTimeMillis() + ":" + java.util.UUID.randomUUID().toString();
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
        java.util.List<String> tr = new java.util.ArrayList<String>();
        HandshakeResult r = handshakeTraced(licenseKey, productSlug, scope, hwid, nonce, tr);
        r.setTrace(tr);
        return r;
    }

    private static String hostOf(String url) {
        try { return java.net.URI.create(url).getHost(); } catch (Exception e) { return "(server)"; }
    }

    private static String maskKey(String k) {
        if (k == null || k.length() <= 8) return "****";
        return k.substring(0, 4) + "..." + k.substring(k.length() - 3);
    }

    private HandshakeResult handshakeTraced(String licenseKey, String productSlug, String scope, String hwid, String nonce, java.util.List<String> tr) {
        try {
            tr.add("1. Request: POST " + hostOf(validationServer) + "/license/<provider>/" + maskKey(licenseKey) + "/handshake, product=" + productSlug + ", fresh nonce, hardware id (SHA-256 of machine identifiers, not raw hardware data)");
            String urlStr = validationServer + "/license/" + userId + "/" + licenseKey + "/handshake";
            JSONObject body = new JSONObject();
            body.put("hwid", hwid);
            body.put("nonce", nonce);
            if (productSlug != null) body.put("productSlug", productSlug);
            if (scope != null) body.put("scope", scope);
            body.put("clientVersion", LIB_VERSION);
            java.security.KeyPair v2Keys = null;
            byte[] clientPubDer = null;
            if (proto2) {
                v2Keys = ProtocolV2.newClientKeys();
                clientPubDer = v2Keys.getPublic().getEncoded();
                tr.add("2. Protocol v2: generated an ephemeral EC P-256 key pair for this attempt (private key never leaves this JVM)");
                body.put("proto", 2);
                body.put("clientPub", Base64.getEncoder().encodeToString(clientPubDer));
                if (contentVersion != null) body.put("contentVersion", contentVersion);
            }

            JSONObject meta = new JSONObject();
            meta.put("os", System.getProperty("os.name"));
            meta.put("arch", System.getProperty("os.arch"));
            body.put("metadata", meta);

            JSONObject resp = postJsonServer(urlStr, body);
            tr.add("3. Server answered; checking status");
            if (resp == null) {
                return HandshakeResult.failure(ValidationType.SERVER_ERROR, "Empty server response");
            }

            String statusStr = resp.optString("status", resp.optString("result", "SERVER_ERROR"));
            ValidationType status = parseStatus(statusStr);

            if (status != ValidationType.VALID) {
                return HandshakeResult.failure(status, resp.optString("message", "Validation failed: " + status));
            }

            // A public key is mandatory: without it the response cannot be authenticated.
            if (publicRsaKey == null || publicRsaKey.isEmpty()) {
                return HandshakeResult.failure(ValidationType.FAILED_CHALLENGE, "Public key required for handshake");
            }

            String tok = resp.optString("token", null);
            TokenInfo tokInfo = null;
            if (tok != null && !tok.isEmpty()) {
                tokInfo = parseToken(tok);
                if (tokInfo == null || !tokInfo.matches(licenseKey, scope, productSlug, hwid) || !nonce.equals(tokInfo.nonce)) {
                    if (debug) System.out.println("[NxGate] Handshake token verification failed!");
                    return HandshakeResult.failure(ValidationType.FAILED_CHALLENGE, "Token mismatch");
                }
                this.lastToken = tok;
                this.lastTokenInfo = tokInfo;
                tr.add("4. Signed token verified with the provider public key (RS256); it matches this license, product, hardware and nonce");
            } else if (requireToken) {
                return HandshakeResult.failure(ValidationType.FAILED_CHALLENGE, "Server returned no signed token");
            } else {
                String signedNonce = resp.optString("signedNonce", null);
                if (signedNonce == null || !verifyChallenge(nonce, signedNonce)) {
                    if (debug) System.out.println("[NxGate] Handshake signed nonce verification failed!");
                    return HandshakeResult.failure(ValidationType.FAILED_CHALLENGE, "Nonce signature mismatch");
                }
            }

            JSONObject sess = resp.optJSONObject("session");
            if (proto2 && sess == null && ((tokInfo != null && tokInfo.proto >= 2) || requireProto2)) {
                // The signed token (or strict mode) says v2 was negotiated: never fall back to legacy.
                return HandshakeResult.failure(ValidationType.FAILED_CHALLENGE, "Protocol downgrade rejected");
            }
            if (proto2 && sess != null) {
                if (tokInfo == null) {
                    return HandshakeResult.failure(ValidationType.FAILED_CHALLENGE, "Signed token required for protocol v2");
                }
                byte[] serverPubDer = Base64.getDecoder().decode(sess.getString("serverPub"));
                byte[] salt = Base64.getDecoder().decode(sess.getString("salt"));
                // The token is signed by the provider key: it authenticates both ephemeral keys.
                if (tokInfo.proto < 2
                        || !ProtocolV2.sha256Hex16(clientPubDer).equals(tokInfo.cpk)
                        || !ProtocolV2.sha256Hex16(serverPubDer).equals(tokInfo.spk)) {
                    return HandshakeResult.failure(ValidationType.FAILED_CHALLENGE, "Session key binding mismatch");
                }
                tr.add("5. Token binds both ephemeral keys (client " + tokInfo.cpk.substring(0, 8) + ", server " + tokInfo.spk.substring(0, 8) + "): no man-in-the-middle key swap");
                byte[] info = ProtocolV2.info(licenseKey, hwid, nonce);
                byte[] sessionKey = ProtocolV2.sessionKey(v2Keys.getPrivate(), serverPubDer, salt, info);
                tr.add("6. Session key derived locally (ECDH + HKDF-SHA256); it was never sent over the network");
                byte[] realKey = ProtocolV2.expand(sessionKey, "nxgate-v2|realkey".getBytes(StandardCharsets.US_ASCII), 16);
                byte[] ivBytes = ProtocolV2.expand(sessionKey, "nxgate-v2|iv".getBytes(StandardCharsets.US_ASCII), 16);
                HandshakeResult v2 = new HandshakeResult(
                        true, ValidationType.VALID, resp.optString("message", "Handshake success"),
                        resp.optString("signedNonce", null), resp.optString("expiresAt", null),
                        resp.optInt("gracePeriodHours", 48), realKey, ivBytes,
                        sess.optString("sessionToken", ""), false);
                v2.setToken(tok);
                JSONObject content = resp.optJSONObject("content");
                if (content != null && contentVersion != null) {
                    byte[] ck = ProtocolV2.unwrap(sessionKey, info,
                            Base64.getDecoder().decode(content.getString("wrappedKey")), 0);
                    tr.add("7. Content key for version " + content.optString("version", contentVersion) + " unwrapped with the session key (AES-256-GCM)");
                    v2.setContent(ck, content.optString("version", contentVersion), content.optString("watermark", null));
                    java.util.Arrays.fill(ck, (byte) 0);
                }
                java.util.Arrays.fill(sessionKey, (byte) 0);
                v2.setProtocol(2);
                tr.add("Result: VALID via protocol v2");
                return v2;
            }

            tr.add("5. Protocol v1 (legacy): server did not negotiate v2, using the HWID-masked key");
            // Unmask crypto payload (legacy protocol)
            JSONObject crypto = resp.optJSONObject("cryptoPayload");
            if (crypto == null || !crypto.has("hwidMaskedKey") || !crypto.has("iv")) {
                return HandshakeResult.failure(ValidationType.SERVER_ERROR, "Missing crypto payload");
            }

            String maskedHex = crypto.getString("hwidMaskedKey");
            String ivHex = crypto.getString("iv");
            String sessionToken = crypto.optString("sessionToken", "");

            byte[] hwidDigest = hwidMaskDigest(hwid);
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

            HandshakeResult ok = new HandshakeResult(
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
            ok.setToken(tok);
            tr.add("Result: VALID via legacy protocol");
            return ok;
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
                java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
                String leafHex = toHex(md.digest(certs[0].getEncoded()));
                String spkiHex = toHex(md.digest(certs[0].getPublicKey().getEncoded()));
                boolean ok = false;
                for (String pin : pinnedSha256) {
                    String p = pin.replace(":", "");
                    if (p.equalsIgnoreCase(spkiHex) || p.equalsIgnoreCase(leafHex)) { ok = true; break; }
                }
                if (!ok) {
                    if (debug) System.out.println("[NxGate] TLS pin mismatch. SPKI=" + spkiHex + " leaf=" + leafHex);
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
        con.setInstanceFollowRedirects(false);
        con.setRequestProperty("User-Agent", LIB_VERSION);
        con.setRequestProperty("X-NxGate-Client", LIB_VERSION);
        con.setRequestProperty("X-NxGate-Proto", "2");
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
            String body = readLimited(in);
            if (debug) System.out.println("[NxGate] Handshake Response code: " + code);
            try {
                return new JSONObject(body);
            } catch (org.json.JSONException je) {
                if (code >= 400 && code < 500) return new JSONObject().put("status", "DENIED");
                throw new IOException("Invalid JSON (HTTP " + code + ")");
            }
        }
    }

    private static String readLimited(BufferedReader in) throws IOException {
        StringBuilder sb = new StringBuilder();
        char[] buf = new char[2048];
        int n;
        while ((n = in.read(buf)) != -1) {
            sb.append(buf, 0, n);
            if (sb.length() > MAX_RESPONSE_BYTES) throw new IOException("Response too large");
        }
        return sb.toString();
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
            qs.append("&hwid=").append(URLEncoder.encode(HWIDProvider.getHWID(), StandardCharsets.UTF_8.name()));
        }
        return validationServer + "/license/" + userId + "/" + licenseKey + "/verify" + qs;
    }

    private JSONObject requestServer(String urlStr) throws IOException {
        URL url = new URL(urlStr);
        HttpURLConnection con = (HttpURLConnection) url.openConnection();
        con.setRequestMethod("GET");
        con.setInstanceFollowRedirects(false);
        con.setRequestProperty("User-Agent", LIB_VERSION);
        con.setRequestProperty("X-NxGate-Client", LIB_VERSION);
        con.setRequestProperty("X-NxGate-Proto", "2");
        con.setConnectTimeout(connectTimeoutMs);
        con.setReadTimeout(readTimeoutMs);

        applyTlsPinningIfNeeded(con);

        int responseCode = con.getResponseCode();
        if (debug) {
            System.out.println("[NxGate] Sending request to URL : " + urlStr);
            System.out.println("[NxGate] Response Code : " + responseCode);
        }

        if (responseCode >= 500) throw new IOException("HTTP " + responseCode);
        java.io.InputStream is = responseCode < 400 ? con.getInputStream() : con.getErrorStream();
        if (is == null) {
            if (responseCode >= 400) return new JSONObject().put("status", "DENIED");
            throw new IOException("Empty response");
        }

        try (BufferedReader in = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8))) {
            String body = readLimited(in);
            if (debug) System.out.println("[NxGate] Response code: " + responseCode);
            try {
                return new JSONObject(body);
            } catch (org.json.JSONException je) {
                if (responseCode >= 400) return new JSONObject().put("status", "DENIED");
                throw new IOException("Invalid JSON (HTTP " + responseCode + ")");
            }
        }
    }

    private PublicKey getPublicKey() throws Exception {
        PublicKey k = parsedPublicKey;
        if (k != null) return k;
        String base64PublicKey = this.publicRsaKey
                .replace("-----BEGIN PUBLIC KEY-----", "").replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s+", "");
        byte[] publicKeyBytes = Base64.getDecoder().decode(base64PublicKey);
        k = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(publicKeyBytes));
        parsedPublicKey = k;
        return k;
    }

    private boolean verifyChallenge(String challenge, String signedChallengeBase64) {
        try {
            byte[] signatureBytes = Base64.getDecoder().decode(signedChallengeBase64);
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initVerify(getPublicKey());
            signature.update(challenge.getBytes(StandardCharsets.UTF_8));
            return signature.verify(signatureBytes);
        } catch (Exception e) {
            if (debug) e.printStackTrace();
            return false;
        }
    }

    /**
     * Verify a server-issued v2 token ("b64url(header).b64url(claims).b64url(signature)", header
     * {"alg":"RS256","kid":..,"typ":"NXG"}, signature over "header.claims") with the public key.
     * Returns the claims, or null if the signature is invalid or the token is malformed.
     * Does NOT check expiry; use {@link TokenInfo#isFresh(long, long)}.
     */
    public TokenInfo parseToken(String token) {
        try {
            if (token == null || publicRsaKey == null || publicRsaKey.isEmpty()) return null;
            String[] parts = token.split("\\.", -1);
            if (parts.length != 3 || parts[0].isEmpty() || parts[1].isEmpty() || parts[2].isEmpty()) return null;
            Base64.Decoder url = Base64.getUrlDecoder();
            // Only RS256 is accepted: the token never chooses its own algorithm.
            JSONObject header = new JSONObject(new String(url.decode(parts[0]), StandardCharsets.UTF_8));
            if (!"RS256".equals(header.optString("alg", ""))) return null;
            byte[] sig = url.decode(parts[2]);
            Signature s = Signature.getInstance("SHA256withRSA");
            s.initVerify(getPublicKey());
            s.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
            if (!s.verify(sig)) return null;
            JSONObject c = new JSONObject(new String(url.decode(parts[1]), StandardCharsets.UTF_8));
            if (c.optInt("v", 0) != 2 || !"VALID".equals(c.optString("res", ""))) return null;
            TokenInfo ti = new TokenInfo(c.optString("lic", null), c.optString("scope", null), c.optString("prod", null),
                    c.optString("hwid", null), c.optString("nonce", null), c.optLong("iat", 0L), c.optLong("exp", 0L));
            ti.proto = c.optInt("proto", 1);
            ti.cpk = c.optString("cpk", null);
            ti.spk = c.optString("spk", null);
            return ti;
        } catch (Exception e) {
            if (debug) e.printStackTrace();
            return null;
        }
    }

    /** Claims of a signed token. */
    public static final class TokenInfo {
        public final String license, scope, product, hwid, nonce;
        public final long issuedAt, expiresAt;
        /** Protocol level, and key-binding claims, present on v2 handshake tokens. */
        public int proto;
        public String cpk, spk;

        TokenInfo(String license, String scope, String product, String hwid, String nonce, long iat, long exp) {
            this.license = license; this.scope = nullIfJsonNull(scope); this.product = nullIfJsonNull(product);
            this.hwid = nullIfJsonNull(hwid); this.nonce = nonce; this.issuedAt = iat; this.expiresAt = exp;
        }

        private static String nullIfJsonNull(String v) { return (v == null || "null".equals(v)) ? null : v; }

        /** True if the token belongs to this license/scope/product/hardware. */
        public boolean matches(String licenseKey, String reqScope, String reqProduct, String hw) {
            if (license == null || !license.equals(licenseKey)) return false;
            if (reqScope != null && !reqScope.equals(scope)) return false;
            if (reqProduct != null && !reqProduct.equals(product)) return false;
            return hwid == null || hwid.equals(hw);
        }

        /**
         * Not expired, not older than maxAgeMs, and not issued in the future
         * (client clock rolled back before issue time, 5 min skew allowed).
         */
        public boolean isFresh(long nowMs, long maxAgeMs) {
            return nowMs < expiresAt && nowMs - issuedAt < maxAgeMs && nowMs >= issuedAt - 5 * 60 * 1000L;
        }
    }

    /**
     * Digest the server XORs into the handshake key: SHA-256 over the UTF-8 bytes of the HWID
     * string that was sent (not the raw digest the string was derived from).
     */
    static byte[] hwidMaskDigest(String hwid) throws java.security.NoSuchAlgorithmException {
        return java.security.MessageDigest.getInstance("SHA-256").digest(hwid.getBytes(StandardCharsets.UTF_8));
    }

    static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }

    public enum ValidationType {

        VALID(true), NOT_FOUND, NOT_ACTIVE, EXPIRED, LICENSE_SCOPE_FAILED,
        IP_LIMIT_EXCEEDED, RATE_LIMIT_EXCEEDED, PRODUCT_MISMATCH,
        FAILED_CHALLENGE, CHALLENGE_EXPIRED, BLACKLISTED, DENIED,
        SERVER_ERROR, CONNECTION_ERROR;

        private final boolean valid;

        ValidationType(boolean valid) { this.valid = valid; }
        ValidationType() { this(false); }

        public boolean isValid() { return valid; }
    }

    /**
     * Map a server status string to an enum value without throwing.
     * Unknown strings become SERVER_ERROR (transient), never a crash.
     */
    static ValidationType parseStatus(String s) {
        if (s == null) return ValidationType.SERVER_ERROR;
        switch (s) {
            case "RATE_LIMITED": return ValidationType.RATE_LIMIT_EXCEEDED;
            case "IP_LIMIT_REACHED": return ValidationType.IP_LIMIT_EXCEEDED;
            default:
                try { return ValidationType.valueOf(s); }
                catch (IllegalArgumentException e) { return ValidationType.SERVER_ERROR; }
        }
    }
}
