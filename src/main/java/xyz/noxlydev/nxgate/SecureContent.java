package xyz.noxlydev.nxgate;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Sealed content ("NXC1" | nonce(12) | ciphertext | tag) decrypted in memory only: nothing is
 * written to disk. The plaintext is a jar/zip whose classes are defined from byte arrays by
 * {@link #loader(ClassLoader)}.
 *
 * <p>Honest limits: the plaintext and the key exist in the JVM heap while the plugin runs, so a
 * heap dump of a running, licensed server still exposes them. This raises the cost of casual
 * copying and ties every copy to a license (see {@link HandshakeResult#getWatermark()}); it
 * does not stop a determined operator.
 */
public final class SecureContent {
    private final Map<String, byte[]> entries = new HashMap<String, byte[]>();
    private final String watermark;

    private SecureContent(Map<String, byte[]> e, String watermark) {
        entries.putAll(e);
        this.watermark = watermark;
    }

    /** Decrypts a sealed blob with the content key delivered in the handshake. */
    public static SecureContent open(byte[] sealed, HandshakeResult hs, String productSlug) throws GeneralSecurityException, IOException {
        byte[] key = hs.getContentKey();
        if (key == null) throw new GeneralSecurityException("No content key delivered");
        if (sealed.length < 4 || sealed[0] != 'N' || sealed[1] != 'X' || sealed[2] != 'C' || sealed[3] != '1') {
            throw new GeneralSecurityException("Not a sealed content blob");
        }
        byte[] aad = ("nxgate-content|" + productSlug + "|" + hs.getContentVersion()).getBytes(StandardCharsets.UTF_8);
        byte[] plain;
        try {
            plain = ProtocolV2.unwrap(key, aad, sealed, 4);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
        Map<String, byte[]> map = new HashMap<String, byte[]>();
        try (ZipInputStream z = new ZipInputStream(new ByteArrayInputStream(plain))) {
            ZipEntry ze;
            while ((ze = z.getNextEntry()) != null) {
                if (ze.isDirectory()) continue;
                ByteArrayOutputStream bo = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int n;
                while ((n = z.read(buf)) > 0) bo.write(buf, 0, n);
                map.put(ze.getName(), bo.toByteArray());
            }
        } catch (IOException notZip) {
            map.clear();
            map.put("data", plain); // raw payload, not a jar
            return new SecureContent(map, hs.getWatermark());
        }
        if (map.isEmpty()) map.put("data", plain); // raw payload, not a jar
        else Arrays.fill(plain, (byte) 0);
        return new SecureContent(map, hs.getWatermark());
    }

    public String getWatermark() { return watermark; }

    /** A resource's bytes (a copy), or {@code null}. */
    public byte[] resource(String name) {
        byte[] b = entries.get(name);
        return b == null ? null : Arrays.copyOf(b, b.length);
    }

    /** Defines classes straight from memory; resources are served from memory as well. */
    public ClassLoader loader(ClassLoader parent) {
        return new ClassLoader(parent) {
            @Override protected Class<?> findClass(String name) throws ClassNotFoundException {
                byte[] b = entries.get(name.replace('.', '/') + ".class");
                if (b == null) throw new ClassNotFoundException(name);
                return defineClass(name, b, 0, b.length);
            }
            @Override public InputStream getResourceAsStream(String name) {
                byte[] b = entries.get(name);
                return b != null ? new ByteArrayInputStream(b) : super.getResourceAsStream(name);
            }
        };
    }

    /** Drops the decrypted material (best effort; the GC may still hold copies). */
    public void close() { entries.clear(); }
}
