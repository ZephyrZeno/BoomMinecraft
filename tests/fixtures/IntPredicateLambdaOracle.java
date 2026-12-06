package java.util.regex;

import java.io.InputStream;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;

/** Independent development-JDK comparison of the actual generated Class. */
public final class IntPredicateLambdaOracle {
    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    public static void main(String[] args) throws Throwable {
        check(args.length == 4, "Class, implementation, host SHA and generated SHA required");
        Class<?> host = Class.forName("java.util.regex.CharPredicates", false, null);
        Class<?> contract = Class.forName("java.util.regex.Pattern$BmpCharPredicate", false, null);
        byte[] original;
        try (InputStream input = host.getResourceAsStream("CharPredicates.class")) {
            check(input != null, "Original host bytes unavailable");
            original = input.readAllBytes();
        }
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        check(HexFormat.of().formatHex(sha.digest(original)).equals(args[2]), "Actual JDK host differs from compiler input");
        byte[] generated = Files.readAllBytes(Path.of(args[0]));
        check(HexFormat.of().formatHex(sha.digest(generated)).equals(args[3]), "Actual generated Class differs");
        MethodHandles.Lookup lookup = MethodHandles.privateLookupIn(host, MethodHandles.lookup());
        check(lookup.hasFullPrivilegeAccess(), "Same-module original lookup privilege required");
        MethodHandles.Lookup hiddenLookup = lookup.defineHiddenClass(generated, true,
                MethodHandles.Lookup.ClassOption.NESTMATE, MethodHandles.Lookup.ClassOption.STRONG);
        Class<?> hidden = hiddenLookup.lookupClass();
        check(hidden.isHidden() && hidden.getClassLoader() == host.getClassLoader()
                && hidden.getModule() == host.getModule() && hidden.getNestHost() == host.getNestHost(),
                "Original loader/module/hidden nestmate identity differs");
        check(hidden.getDeclaredFields().length == 0, "Unexpected capture fields");
        MethodHandle factory = hiddenLookup.findStatic(hidden, "$capture", MethodType.methodType(contract));
        Object first = factory.invokeWithArguments();
        Object second = factory.invokeWithArguments();
        check(first != second && contract.isInstance(first) && contract.isInstance(second), "Actual typed fresh closures required");
        MethodType signature = MethodType.methodType(boolean.class, int.class);
        MethodHandle implementation = lookup.findStatic(host, args[1], signature);
        MethodHandle sam = hiddenLookup.findVirtual(hidden, "is", signature);
        int cases = 0;
        int[] edges = {Integer.MIN_VALUE, -1, 128, 255, 0x0660, 0xFF19, 0x1F600, Integer.MAX_VALUE};
        for (Object receiver : new Object[]{first, second}) {
            MethodHandle actual = sam.bindTo(receiver);
            for (int value = 0; value < 128; value++) {
                boolean expected = (boolean) implementation.invokeExact(value);
                check(expected == (value >= 48 && value <= 57), "Original ASCII predicate range differs");
                check((boolean) actual.invokeExact(value) == expected, "Generated ASCII predicate differs");
                cases++;
            }
            for (int value : edges) {
                boolean expected = (boolean) implementation.invokeExact(value);
                check((boolean) actual.invokeExact(value) == expected && !expected, "Generated edge predicate differs");
                cases++;
            }
        }
        System.out.println("{\"verified\":true,\"cases\":" + cases
                + ",\"reference_only\":true,\"original_game_executed\":false}");
    }
}
