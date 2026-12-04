// Manual E2E: needs a running backend with a seeded ContentKey. args: <public.pem> <url> [sealed.enc]
import xyz.noxlydev.nxgate.*;
public class ProtocolV2E2E {
  public static void main(String[] a) throws Exception {
    String pub = new String(java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(a[0])));
    NxGate g = new NxGate("16777218", pub).setValidationServer(a[1]).contentVersion("1.0.0").requireToken(true);
    HandshakeResult r = g.handshake("key-product", "noxaeapi", "noxaeapi");
    System.out.println("status=" + r.getStatus() + " valid=" + r.isValid());
    System.out.println("realKeyLen=" + (r.getRealAesKey()==null?-1:r.getRealAesKey().length) + " ivLen=" + (r.getIv()==null?-1:r.getIv().length) + " session=" + (r.getSessionToken()!=null));
    System.out.println("contentVersion=" + r.getContentVersion() + " watermark=" + r.getWatermark() + " keyLen=" + (r.getContentKey()==null?-1:r.getContentKey().length));
    if (r.getContentKey()!=null && a.length>2) {
      SecureContent sc = SecureContent.open(java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(a[2])), r, "noxaeapi");
      System.out.println("decrypted=" + new String(sc.resource("data")).trim());
    }
    HandshakeResult l = new NxGate("16777218", pub).setValidationServer(a[1]).proto2(false).handshake("key-product","noxaeapi","noxaeapi");
    System.out.println("legacy status=" + l.getStatus() + " keyLen=" + (l.getRealAesKey()==null?-1:l.getRealAesKey().length) + " content=" + l.getContentKey());
    HandshakeResult bad = new NxGate("16777218", pub).setValidationServer(a[1]).contentVersion("1.0.0").handshake("key-missing","noxaeapi","noxaeapi");
    System.out.println("missing status=" + bad.getStatus());
  }
}
