package boom.development;

import java.io.InputStream;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.concurrent.atomic.AtomicInteger;

/** Development reference only; never used by the assembly game runtime. */
public final class ReferencePredicateLambdaOracle {
    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    private static String sha(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    public static void main(String[] args) throws Throwable {
        byte[] generated = Files.readAllBytes(Path.of(args[0]));
        Class<?> host = Class.forName(args[1], false, ReferencePredicateLambdaOracle.class.getClassLoader());
        try (InputStream input = host.getResourceAsStream("/" + host.getName().replace('.', '/') + ".class")) {
            require(input != null && sha(input.readAllBytes()).equals(args[6]), "Original host bytes differ");
        }
        require(sha(generated).equals(args[7]), "Generated Class bytes differ");
        MethodHandles.Lookup lookup = MethodHandles.privateLookupIn(host, MethodHandles.lookup());
        require(lookup.hasFullPrivilegeAccess(), "Same-module original lookup required");
        MethodHandles.Lookup hiddenLookup = lookup.defineHiddenClass(generated, true,
                MethodHandles.Lookup.ClassOption.NESTMATE, MethodHandles.Lookup.ClassOption.STRONG);
        Class<?> hidden = hiddenLookup.lookupClass();
        require(hidden.getClassLoader() == host.getClassLoader() && hidden.getModule() == host.getModule()
                && hidden.getNestHost() == host, "Original loader/module/nest identity required");
        MethodType samType = MethodType.fromMethodDescriptorString(args[4], host.getClassLoader());
        MethodType factoryType = MethodType.fromMethodDescriptorString(args[5], host.getClassLoader());
        require(samType.parameterCount() == 1 && samType.returnType() == boolean.class
                && factoryType.parameterCount() == 0, "Exact original reference predicate shape");
        Class<?> argument = samType.parameterType(0);
        require(argument.isInterface(), "Original argument interface fixture required");
        MethodHandle original = lookup.findStatic(host, args[2], samType);
        MethodHandle factory = hiddenLookup.findStatic(hidden, "$capture", factoryType);
        MethodHandle sam = hiddenLookup.findVirtual(hidden, args[3], samType);
        AtomicInteger argumentCalls = new AtomicInteger();
        Object first = Proxy.newProxyInstance(host.getClassLoader(), new Class<?>[]{argument},
                (receiver, method, values) -> { argumentCalls.incrementAndGet(); throw new AssertionError("Unexpected argument method call"); });
        Object second = Proxy.newProxyInstance(host.getClassLoader(), new Class<?>[]{argument},
                (receiver, method, values) -> { argumentCalls.incrementAndGet(); throw new AssertionError("Unexpected argument method call"); });
        int cases = 0;
        for (int i = 0; i < 2; i++) {
            Object closure = factory.invokeWithArguments();
            require(hidden.isInstance(closure), "Actual generated receiver required");
            for (Object value : new Object[]{null, first, second}) {
                Object expected = original.invokeWithArguments(value);
                Object observed = sam.invokeWithArguments(closure, value);
                require(Boolean.TRUE.equals(expected) && expected.equals(observed), "Original/generated boolean results differ");
                cases++;
            }
        }
        require(argumentCalls.get() == 0 && cases == 6, "Original constant predicate does not dereference arguments");
        System.out.println("{\"verified\":true,\"cases\":6,\"reference_only\":true,\"original_game_executed\":false}");
    }
}
