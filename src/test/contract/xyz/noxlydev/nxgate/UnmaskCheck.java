package xyz.noxlydev.nxgate;

/**
 * Golden vector shared with the backend (derive_hwid_masked_key) and the Rust SDK:
 * masked = sha256(secret)[..16] XOR sha256(hwid string)[..16]. Run:
 *   javac -cp classes -d out UnmaskCheck.java && java -cp out:classes xyz.noxlydev.nxgate.UnmaskCheck
 */
public class UnmaskCheck {
    public static void main(String[] a) throws Exception {
        String hwid = "ab".repeat(32);
        byte[] masked = NxGate.fromHex("271e9c79452ce52b806419d61decc59d");
        byte[] d = NxGate.hwidMaskDigest(hwid);
        byte[] real = new byte[16];
        for (int i = 0; i < 16; i++) real[i] = (byte) (masked[i] ^ d[i]);
        String got = NxGate.toHex(real);
        String want = "0004dd429615205b1fb8f33a5c1d8a8c";
        System.out.println(got.equals(want) ? "UNMASK OK" : "UNMASK MISMATCH " + got);
        System.exit(got.equals(want) ? 0 : 1);
    }
}
