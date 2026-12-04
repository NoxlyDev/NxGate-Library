import java.io.File;
import java.lang.reflect.Method;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.logging.Logger;

/**
 * Contract check for plugins that drive NxGate only through reflection (NoxAeApi LicenseManager).
 * Every class, method NAME and exact parameter types used there must exist, and builder methods
 * must return the Builder. Exit code 1 on any mismatch.
 *
 * Usage: javac -cp nxgate.jar:json.jar -d out ReflectionContractCheck.java
 *        java -cp out:nxgate.jar:json.jar ReflectionContractCheck
 * Works with the compiled 1.2.0 classes and with a released jar (baseline 1.0.10).
 */
public class ReflectionContractCheck {
    static int failures = 0;

    static void check(boolean ok, String what) {
        System.out.println((ok ? "ok   " : "FAIL ") + what);
        if (!ok) failures++;
    }

    static Method method(Class<?> c, String name, Class<?>... params) {
        try { return c.getMethod(name, params); } catch (NoSuchMethodException e) { return null; }
    }

    public static void main(String[] args) throws Exception {
        Class<?> hardened = Class.forName("xyz.noxlydev.nxgate.HardenedNxGate");
        Class<?> builder = Class.forName("xyz.noxlydev.nxgate.HardenedNxGate$Builder");
        Class<?> validType = Class.forName("xyz.noxlydev.nxgate.NxGate$ValidationType");
        Class<?> hsResult = Class.forName("xyz.noxlydev.nxgate.HandshakeResult");

        // HardenedNxGate surface used by LicenseManager
        check(method(hardened, "verifyBlocking", String.class) != null, "HardenedNxGate.verifyBlocking(String)");
        check(method(hardened, "handshakeBlocking", String.class) != null, "HardenedNxGate.handshakeBlocking(String)");
        check(method(hardened, "isLicenseValid") != null, "HardenedNxGate.isLicenseValid()");
        check(method(hardened, "startHeartbeat", Supplier.class) != null, "HardenedNxGate.startHeartbeat(Supplier)");
        check(method(hardened, "shutdown") != null, "HardenedNxGate.shutdown()");
        Method last = method(hardened, "getLastResult");
        check(last != null && last.getReturnType() == validType, "HardenedNxGate.getLastResult() -> NxGate$ValidationType");
        Method vb = method(hardened, "verifyBlocking", String.class);
        check(vb != null && vb.getReturnType() == boolean.class, "verifyBlocking returns boolean");

        // Builder surface (names + exact parameter types, as the plugin calls them)
        Object[][] b = {
            {"userId", new Class<?>[]{String.class}}, {"publicKey", new Class<?>[]{String.class}},
            {"scope", new Class<?>[]{String.class}}, {"productSlug", new Class<?>[]{String.class}},
            {"cacheDir", new Class<?>[]{File.class}},
            {"gracePeriod", new Class<?>[]{long.class, TimeUnit.class}},
            {"heartbeat", new Class<?>[]{long.class, TimeUnit.class}},
            {"retry", new Class<?>[]{int.class, long.class}},
            {"logger", new Class<?>[]{Logger.class}},
            {"onRevoked", new Class<?>[]{Consumer.class}},
            {"tlsPins", new Class<?>[]{List.class}},
        };
        for (Object[] e : b) {
            Method m = method(builder, (String) e[0], (Class<?>[]) e[1]);
            check(m != null && builder.isAssignableFrom(m.getReturnType()), "Builder." + e[0] + " returns Builder");
        }
        Method build = method(builder, "build");
        check(build != null && hardened.isAssignableFrom(build.getReturnType()), "Builder.build() -> HardenedNxGate");

        // HandshakeResult getters used after handshakeBlocking
        String[][] g = {{"isValid", "boolean"}, {"getStatus", validType.getName()}, {"getRealAesKey", "[B"},
                        {"getIv", "[B"}, {"getSessionToken", "java.lang.String"}, {"isGrace", "boolean"}};
        for (String[] e : g) {
            Method m = method(hsResult, e[0]);
            check(m != null && m.getReturnType().getName().equals(e[1]), "HandshakeResult." + e[0] + "() -> " + e[1]);
        }

        // The plugin's build sequence must still work end to end (no network call is made by build()).
        Object bld = builder.getMethod("userId", String.class).invoke(builder.getDeclaredConstructor().newInstance(), "16777218");
        bld = builder.getMethod("publicKey", String.class).invoke(bld, "-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----");
        bld = builder.getMethod("scope", String.class).invoke(bld, "noxaeapi");
        bld = builder.getMethod("cacheDir", File.class).invoke(bld, new File(System.getProperty("java.io.tmpdir")));
        bld = builder.getMethod("serverUrl", String.class).invoke(bld, "http://127.0.0.1:1");
        boolean built;
        try { built = builder.getMethod("build").invoke(bld) != null; } catch (Exception ex) { built = false; }
        check(built, "plugin-style builder chain builds a HardenedNxGate instance");

        System.out.println(failures == 0 ? "CONTRACT OK" : ("CONTRACT BROKEN: " + failures + " mismatch(es)"));
        System.exit(failures == 0 ? 0 : 1);
    }
}
