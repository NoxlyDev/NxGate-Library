package xyz.noxlydev.nxgate;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

/**
 * Protocol v2 primitives: ephemeral ECDH (P-256), HKDF-SHA256 and AES-256-GCM. The session key
 * is derived on both sides and never sent. Java 8 compatible.
 */
final class ProtocolV2 {
    static final String ALG = "ECDH-P256+HKDF-SHA256+A256GCM";

    private ProtocolV2() {}

    static KeyPair newClientKeys() throws GeneralSecurityException {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        return g.generateKeyPair();
    }

    /** Must match backend {@code session_info}. */
    static byte[] info(String license, String hwid, String clientNonce) {
        return ("nxgate-v2|" + license + "|" + hwid + "|" + clientNonce).getBytes(StandardCharsets.UTF_8);
    }

    static byte[] hmac(byte[] key, byte[] data) throws GeneralSecurityException {
        Mac m = Mac.getInstance("HmacSHA256");
        m.init(new SecretKeySpec(key.length == 0 ? new byte[32] : key, "HmacSHA256"));
        return m.doFinal(data);
    }

    /** HKDF-Expand (RFC 5869) with a 32-byte PRK, up to 255*32 bytes. */
    static byte[] expand(byte[] prk, byte[] info, int len) throws GeneralSecurityException {
        byte[] out = new byte[len];
        byte[] t = new byte[0];
        int pos = 0;
        for (int i = 1; pos < len; i++) {
            byte[] in = new byte[t.length + info.length + 1];
            System.arraycopy(t, 0, in, 0, t.length);
            System.arraycopy(info, 0, in, t.length, info.length);
            in[in.length - 1] = (byte) i;
            t = hmac(prk, in);
            int n = Math.min(t.length, len - pos);
            System.arraycopy(t, 0, out, pos, n);
            pos += n;
        }
        return out;
    }

    /** HKDF-SHA256(ikm = ECDH secret, salt, info) -> 32 bytes. */
    static byte[] sessionKey(PrivateKey clientPriv, byte[] serverPubDer, byte[] salt, byte[] info)
            throws GeneralSecurityException {
        PublicKey serverPub = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(serverPubDer));
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(clientPriv);
        ka.doPhase(serverPub, true);
        byte[] shared = ka.generateSecret();
        byte[] prk = hmac(salt, shared);
        Arrays.fill(shared, (byte) 0);
        return expand(prk, info, 32);
    }

    /** AES-256-GCM over {@code nonce(12) || ciphertext || tag}. */
    static byte[] unwrap(byte[] key, byte[] aad, byte[] blob, int offset) throws GeneralSecurityException {
        if (blob.length < offset + 12 + 16) throw new GeneralSecurityException("blob too short");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, blob, offset, 12));
        c.updateAAD(aad);
        return c.doFinal(blob, offset + 12, blob.length - offset - 12);
    }

    static String sha256Hex16(byte[] data) throws GeneralSecurityException {
        byte[] d = MessageDigest.getInstance("SHA-256").digest(data);
        return NxGate.toHex(Arrays.copyOf(d, 16));
    }
}
