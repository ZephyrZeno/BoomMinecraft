package boom.development;

import com.mojang.serialization.Codec;
import com.mojang.serialization.DataResult;
import com.mojang.serialization.MapCodec;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.HexFormat;
import java.util.Objects;
import java.util.function.Function;
import java.util.function.Supplier;

/** Development-only reference for shared static and exact int/float captured Class programs. */
public final class StaticCohortLambdaOracle {
    private record Outcome(Object value, Class<?> failure) {}

    private static Outcome original(MethodHandle target, Object[] captures, Object argument, boolean hasArgument, Class<?> argumentType) {
        try {
            List<Object> values = new ArrayList<>(Arrays.asList(captures));
            if (hasArgument) values.add(argumentType.cast(argument));
            return new Outcome(target.invokeWithArguments(values), null);
        }
        catch (Throwable error) { return new Outcome(null, error.getClass()); }
    }

    @SuppressWarnings("unchecked")
    private static Outcome generated(Object closure, Object argument, boolean hasArgument) {
        try {
            return new Outcome(hasArgument ? ((Function<Object, Object>) closure).apply(argument)
                    : ((Supplier<?>) closure).get(), null);
        } catch (Throwable error) { return new Outcome(null, error.getClass()); }
    }

    private static Object comparable(Object value) {
        if (value instanceof DataResult.Success<?> success)
            return Arrays.asList(value.getClass(), success.value());
        if (value instanceof DataResult<?> result)
            return Arrays.asList(value.getClass(), result.result().orElse(null),
                    result.error().map(error -> error.message()).orElse(null));
        return value;
    }

    private static Outcome observed(Outcome outcome) {
        if (outcome.failure != null) return outcome;
        try { return new Outcome(comparable(outcome.value), null); }
        catch (Throwable error) { return new Outcome(null, error.getClass()); }
    }

    private static String classHash(Class<?> type) throws Exception {
        try (var input = type.getResourceAsStream("/" + type.getName().replace('.', '/') + ".class")) {
            if (input == null) throw new AssertionError("Original Class resource unavailable");
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(input.readAllBytes()));
        }
    }

    public static void main(String[] args) throws Throwable {
        Class<?> host = Class.forName(args[5].replace('/', '.'), false,
                StaticCohortLambdaOracle.class.getClassLoader());
        Class<?> owner = Class.forName(args[1].replace('/', '.'), false, host.getClassLoader());
        MethodHandles.Lookup lookup = MethodHandles.privateLookupIn(host, MethodHandles.lookup());
        MethodHandles.Lookup hidden = lookup.defineHiddenClass(Files.readAllBytes(Path.of(args[0])), true,
                MethodHandles.Lookup.ClassOption.NESTMATE, MethodHandles.Lookup.ClassOption.STRONG);
        Method declaration = Arrays.stream(hidden.lookupClass().getDeclaredMethods())
                .filter(m -> m.getName().equals("$capture")).findFirst().orElseThrow();
        MethodHandle factory = hidden.findStatic(hidden.lookupClass(), "$capture",
                MethodType.methodType(declaration.getReturnType(), declaration.getParameterTypes()));
        MethodHandle target = lookup.findStatic(owner, args[2],
                MethodType.fromMethodDescriptorString(args[3], owner.getClassLoader()));
        boolean hasArgument = declaration.getReturnType() == Function.class;
        if (!hasArgument && declaration.getReturnType() != Supplier.class)
            throw new AssertionError("Reference fixture requires exactly Function or Supplier");
        Class<?> argumentType = hasArgument ? MethodType.fromMethodDescriptorString("(" + args[4] + ")V",
                owner.getClassLoader()).parameterType(0) : null;
        boolean hasInts = Arrays.stream(declaration.getParameterTypes()).anyMatch(type -> type == int.class);
        boolean hasFloats = Arrays.stream(declaration.getParameterTypes()).anyMatch(type -> type == float.class);
        boolean hasFunctions = Arrays.stream(declaration.getParameterTypes()).anyMatch(type -> type == Function.class);
        int[] patterns = {0, -1, Integer.MIN_VALUE, Integer.MAX_VALUE, 1, 0x12345678};
        int[] floatPatterns = {0, 0x80000000, 0x3F800000, 0xBF800000, 0x7F800000, 0xFF800000,
                0x7FC01234, 0x7FA00001, 1, 0x007FFFFF, 0x00800000, 0x7F7FFFFF};
        int cases = 0;
        for (int variant = 0; variant < (hasFloats ? floatPatterns.length : hasInts ? patterns.length : 1); ++variant) {
          for (int referenceVariant = 0; referenceVariant < (hasFunctions ? 3 : 1); ++referenceVariant) {
            Object[] captures = new Object[declaration.getParameterCount()];
            for (int i = 0; i < captures.length; ++i) {
                Class<?> type = declaration.getParameterTypes()[i];
                if (type == int.class) captures[i] = patterns[(variant + i) % patterns.length];
                else if (type == float.class) captures[i] = Float.intBitsToFloat(floatPatterns[(variant + i) % floatPatterns.length]);
                else if (type == String.class) captures[i] = "captured-中文";
                else if (type == Integer.class) captures[i] = Integer.valueOf(5);
                else if (type == Float.class) captures[i] = Float.valueOf(5.0f);
                else if (type == Function.class) captures[i] = referenceVariant == 1 ? null
                        : referenceVariant == 2 ? (Function<Object, String>) value -> { throw new IllegalStateException("capture-target"); }
                        : (Function<Object, String>) value -> "captured-" + value;
                else throw new AssertionError("Unsupported reference capture fixture: " + type);
            }
            Object closure = factory.invokeWithArguments(captures);
            if (factory.invokeWithArguments(captures) == closure) throw new AssertionError("Factory reused an object");
            for (int i = 0; i < captures.length; ++i) {
                Field field = hidden.lookupClass().getDeclaredField("c" + i);
                field.setAccessible(true);
                if (field.getType() == float.class) {
                    if (Float.floatToRawIntBits(field.getFloat(closure)) != Float.floatToRawIntBits((Float) captures[i]))
                        throw new AssertionError("Float capture raw bits changed");
                } else if (!Objects.equals(field.get(closure), captures[i])) throw new AssertionError("Capture width/order changed");
            }
            Object[] values = !hasArgument ? new Object[]{null} : argumentType == MapCodec.class
                    ? new Object[]{null, Codec.STRING.fieldOf("value"), "wrong-type", 1}
                    : argumentType == Integer.class ? new Object[]{null, 0, 8, "wrong-type"}
                    : new Object[]{null, "", "value", "中文"};
            if (argumentType == Float.class) {
                values = new Object[floatPatterns.length + 2];
                values[0] = null;
                values[1] = "wrong-type";
                for (int i = 0; i < floatPatterns.length; ++i) values[i + 2] = Float.intBitsToFloat(floatPatterns[i]);
            }
            for (Object value : values) {
                Outcome actual = observed(generated(closure, value, hasArgument));
                Outcome expected = observed(original(target, captures, value, hasArgument, argumentType));
                if (actual.failure != expected.failure
                        || actual.failure == null && !Objects.equals(actual.value, expected.value))
                    throw new AssertionError("Original static result/failure differs");
                cases++;
            }
          }
        }
        System.out.println("{\"verified\":true,\"cases\":" + cases + ",\"reference_only\":true,"
                + "\"float_capture_raw_bits_checked\":" + hasFloats + ","
                + "\"lookup_host_sha256\":\"" + classHash(host) + "\","
                + "\"implementation_owner_sha256\":\"" + classHash(owner) + "\"}");
    }
}
