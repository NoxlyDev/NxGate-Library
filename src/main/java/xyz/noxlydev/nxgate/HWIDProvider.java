package xyz.noxlydev.nxgate;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.net.NetworkInterface;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.Enumeration;

/**
 * Robust, cross-platform Hardware ID (HWID) generator.
 * Produces a stable, unique 64-character SHA-256 hex string bound to the host machine.
 */
public final class HWIDProvider {

    private HWIDProvider() {}

    private static volatile File dataDir = null;
    private static volatile String cachedHWID = null;
    private static volatile byte[] cachedHWIDDigest = null;

    /**
     * Folder used to persist a generated machine id when the OS exposes none
     * (typical in Docker/Pterodactyl). Call before the first {@link #getHWID()}.
     */
    public static void setDataDir(File dir) {
        if (cachedHWID == null) dataDir = dir;
    }

    /**
     * Get the machine's 64-character SHA-256 HWID string.
     */
    public static String getHWID() {
        if (cachedHWID != null) {
            return cachedHWID;
        }

        synchronized (HWIDProvider.class) {
            if (cachedHWID != null) {
                return cachedHWID;
            }

            StringBuilder sb = new StringBuilder();
            String os = System.getProperty("os.name", "").toLowerCase();

            // 1. OS & Core System Arch
            sb.append(System.getProperty("os.name", "")).append(';');
            sb.append(System.getProperty("os.arch", "")).append(';');

            // 2. Platform-specific machine identifiers
            if (os.contains("win")) {
                String winId = getWindowsGuid();
                if (winId != null && !winId.isEmpty()) {
                    sb.append("win:").append(winId).append(';');
                }
            } else if (os.contains("linux")) {
                String linuxId = getLinuxMachineId();
                if (linuxId != null && !linuxId.isEmpty()) {
                    sb.append("linux:").append(linuxId).append(';');
                }
            } else if (os.contains("mac")) {
                String macId = getMacSerialNumber();
                if (macId != null && !macId.isEmpty()) {
                    sb.append("mac:").append(macId).append(';');
                }
            }

            boolean hasPlatformId = sb.indexOf("win:") >= 0 || sb.indexOf("linux:") >= 0 || sb.indexOf("mac:") >= 0;

            // 3. No platform id (containers): use an id persisted in the data folder
            String persisted = hasPlatformId ? null : getPersistentId();
            if (persisted != null) {
                sb.append("pid:").append(persisted).append(';');
            } else {
                // Stable MAC (lowest of all real NICs) - order of NICs is not stable
                String mac = getPrimaryMacAddress();
                if (mac != null && !mac.isEmpty()) {
                    sb.append("mac-addr:").append(mac).append(';');
                }
                // 4. user.name only as last resort
                if (!hasPlatformId) {
                    sb.append(System.getProperty("user.name", ""));
                }
            }

            try {
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                byte[] digest = md.digest(sb.toString().getBytes(StandardCharsets.UTF_8));
                cachedHWIDDigest = digest;
                cachedHWID = toHex(digest);
            } catch (Exception e) {
                // Extreme fallback
                cachedHWID = "0000000000000000000000000000000000000000000000000000000000000000";
                cachedHWIDDigest = new byte[32];
            }

            return cachedHWID;
        }
    }

    /**
     * Get the machine's 32-byte SHA-256 HWID digest directly.
     */
    public static byte[] getHWIDBytes() {
        getHWID();
        return cachedHWIDDigest;
    }

    private static String getPersistentId() {
        File dir = dataDir;
        if (dir == null) return null;
        try {
            File f = new File(dir, ".nxgate-id");
            if (f.isFile() && f.length() > 0 && f.length() < 256) {
                String v = new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8).trim();
                if (!v.isEmpty()) return v;
            }
            dir.mkdirs();
            String id = java.util.UUID.randomUUID().toString();
            Files.write(f.toPath(), id.getBytes(StandardCharsets.UTF_8));
            return id;
        } catch (Exception e) {
            return null;
        }
    }

    /** Run a command with a timeout; returns stdout or null. Never hangs. */
    private static String runCommand(String[] cmd) {
        Process p = null;
        try {
            p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
            if (!p.waitFor(3, java.util.concurrent.TimeUnit.SECONDS)) return null;
            return new String(readAll(p.getInputStream()), StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        } finally {
            if (p != null) p.destroyForcibly();
        }
    }

    private static byte[] readAll(java.io.InputStream is) throws java.io.IOException {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[1024];
        int n;
        while ((n = is.read(buf)) != -1 && out.size() < 16384) out.write(buf, 0, n);
        return out.toByteArray();
    }

    private static String getPrimaryMacAddress() {
        try {
            Enumeration<NetworkInterface> nics = NetworkInterface.getNetworkInterfaces();
            String best = null;
            while (nics != null && nics.hasMoreElements()) {
                NetworkInterface ni = nics.nextElement();
                if (ni.isLoopback() || ni.isVirtual() || !ni.isUp()) continue;
                byte[] mac = ni.getHardwareAddress();
                if (mac != null && mac.length > 0) {
                    String hex = toHex(mac);
                    if (best == null || hex.compareTo(best) < 0) best = hex;
                }
            }
            return best;
        } catch (Exception ignored) {}
        return null;
    }

    private static String getWindowsGuid() {
        String out = runCommand(new String[]{
            "reg", "query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid"
        });
        if (out == null) return null;
        for (String line : out.split("\\r?\\n")) {
            if (line.contains("MachineGuid")) {
                String[] parts = line.trim().split("\\s+");
                if (parts.length >= 3) return parts[2].trim();
            }
        }
        return null;
    }

    private static String getLinuxMachineId() {
        // Try /etc/machine-id
        File f1 = new File("/etc/machine-id");
        if (f1.exists() && f1.canRead()) {
            try {
                return new String(Files.readAllBytes(f1.toPath()), StandardCharsets.UTF_8).trim();
            } catch (Exception ignored) {}
        }
        // Try /var/lib/dbus/machine-id
        File f2 = new File("/var/lib/dbus/machine-id");
        if (f2.exists() && f2.canRead()) {
            try {
                return new String(Files.readAllBytes(f2.toPath()), StandardCharsets.UTF_8).trim();
            } catch (Exception ignored) {}
        }
        // Try DMI product UUID
        File f3 = new File("/sys/class/dmi/id/product_uuid");
        if (f3.exists() && f3.canRead()) {
            try {
                return new String(Files.readAllBytes(f3.toPath()), StandardCharsets.UTF_8).trim();
            } catch (Exception ignored) {}
        }
        return null;
    }

    private static String getMacSerialNumber() {
        String out = runCommand(new String[]{"ioreg", "-rd1", "-c", "IOPlatformExpertDevice"});
        if (out == null) return null;
        for (String line : out.split("\\r?\\n")) {
            if (line.contains("IOPlatformUUID")) {
                String[] parts = line.split("=");
                if (parts.length >= 2) return parts[1].replace("\"", "").trim();
            }
        }
        return null;
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
