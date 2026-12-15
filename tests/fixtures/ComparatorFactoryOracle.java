package java.util;

import java.io.*;
import java.lang.invoke.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.function.Function;

/** Development JDK oracle for the exact generated Class, never a game runtime. */
public final class ComparatorFactoryOracle {
    private enum Key implements Function<String, Integer> {
        LENGTH;
        public Integer apply(String s) { return s.length(); }
    }

    private static final class Recorder implements Function<String, Integer> {
        private final List<String> inputs = new ArrayList<>();
        public Integer apply(String s) {
            inputs.add(s);
            if (s.equals("throw")) throw new IllegalArgumentException("bad key");
            return s.length();
        }
    }

    private static void check(boolean value, String what) {
        if (!value) throw new AssertionError(what);
    }

    private static byte[] serialize(Object object) throws IOException {
        var bytes = new ByteArrayOutputStream();
        try (var stream = new ObjectOutputStream(bytes)) { stream.writeObject(object); }
        return bytes.toByteArray();
    }

    private static String result(Comparator<String> cmp, String a, String b) {
        try {
            return Integer.toString(cmp.compare(a, b));
        } catch (RuntimeException e) {
            return e.getClass().getName();
        }
    }

    @SuppressWarnings("unchecked")
    public static void main(String[] args) throws Throwable {
        byte[] bytes = Files.readAllBytes(Path.of(args[0]));
        var sha = MessageDigest.getInstance("SHA-256");
        byte[] original;
        try (var in = Comparator.class.getResourceAsStream("Comparator.class")) {
            original = Objects.requireNonNull(in).readAllBytes();
        }
        check(HexFormat.of().formatHex(sha.digest(original)).equals(args[1]), "host digest");
        check(HexFormat.of().formatHex(sha.digest(bytes)).equals(args[2]), "generated digest");
        var host = MethodHandles.privateLookupIn(Comparator.class, MethodHandles.lookup());
        var lookup = host.defineHiddenClass(bytes, true, MethodHandles.Lookup.ClassOption.NESTMATE);
        Class<?> cls = lookup.lookupClass();
        check(cls.getNestHost() == Comparator.class && cls.isHidden(), "lookup host");
        check(Arrays.equals(cls.getInterfaces(), new Class<?>[]{Comparator.class, Serializable.class}), "interfaces");
        var factory = lookup.findStatic(cls, "$capture", MethodType.methodType(Comparator.class, Function.class));
        Comparator<String> generated = (Comparator<String>) factory.invoke(Key.LENGTH);
        Comparator<String> reference = Comparator.comparing(Key.LENGTH);
        check(generated.getClass() == cls && generated.equals(generated) && !generated.equals(reference), "identity");
        var replace = lookup.findVirtual(cls, "writeReplace", MethodType.methodType(Object.class));
        var payload = (SerializedLambda) replace.invoke(generated);
        check(payload.getCapturingClass().equals("java/util/Comparator")
              && payload.getFunctionalInterfaceClass().equals("java/util/Comparator")
              && payload.getFunctionalInterfaceMethodName().equals("compare")
              && payload.getFunctionalInterfaceMethodSignature().equals("(Ljava/lang/Object;Ljava/lang/Object;)I")
              && payload.getImplMethodKind() == MethodHandleInfo.REF_invokeStatic
              && payload.getImplClass().equals("java/util/Comparator") && payload.getImplMethodName().equals(args[3])
              && payload.getImplMethodSignature().equals("(Ljava/util/function/Function;Ljava/lang/Object;Ljava/lang/Object;)I")
              && payload.getInstantiatedMethodType().equals(payload.getFunctionalInterfaceMethodSignature())
              && payload.getCapturedArgCount() == 1 && payload.getCapturedArg(0) == Key.LENGTH, "serialization tuple");
        byte[] data = serialize(generated);
        check(Arrays.equals(data, serialize(reference)), "serialized representation");
        Comparator<String> restored;
        try (var in = new ObjectInputStream(new ByteArrayInputStream(data))) {
            restored = (Comparator<String>) in.readObject();
        }
        var first = new Recorder();
        var second = new Recorder();
        Comparator<String> tracked = (Comparator<String>) factory.invoke(first);
        Comparator<String> expected = Comparator.comparing(second);
        try {
            serialize(tracked);
            throw new AssertionError("non-serializable capture accepted");
        } catch (NotSerializableException expectedFailure) {
            check(expectedFailure.getMessage().contains("Recorder"), "non-serializable capture");
        }
        String[] values = {null, "", "a", "xx", "zz", "three", "throw", "\ud83d\udca1"};
        int cases = 0;
        for (String a : values) for (String b : values) {
            String baseline = result(reference, a, b);
            check(result(generated, a, b).equals(baseline), "compare");
            check(result(restored, a, b).equals(baseline), "deserialized compare");
            check(result(generated.reversed(), a, b).equals(result(reference.reversed(), a, b)), "default reversed");
            first.inputs.clear();
            second.inputs.clear();
            check(result(tracked, a, b).equals(result(expected, a, b)) && first.inputs.equals(second.inputs),
                  "capture order and exception");
            cases++;
        }
        System.out.printf("{\"verified\":true,\"pairs\":%d,\"serialized_bytes\":%d,\"reference_only\":true}%n",
                          cases, data.length);
    }
}
