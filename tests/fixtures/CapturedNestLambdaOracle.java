import com.mojang.datafixers.kinds.App;
import com.mojang.serialization.JsonOps;
import com.mojang.serialization.MapEncoder;
import com.mojang.serialization.codecs.RecordCodecBuilder;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.function.Function;

/** Development-only checks of emitted Classes against original private DFU methods. */
public final class CapturedNestLambdaOracle {
    private static Object value(Class<?> type, int index) {
        if (type == RecordCodecBuilder.Instance.class) return RecordCodecBuilder.instance();
        if (type == RecordCodecBuilder.class || type == App.class)
            return RecordCodecBuilder.point("capture-" + index);
        if (type == Function.class) return Function.identity();
        if (type == Object.class) return "argument-" + index;
        throw new AssertionError("Unsupported original reference fixture type: " + type);
    }

    private record Outcome(Object value, Class<?> failure) {}

    private static Outcome original(MethodHandle method, Object[] captured, Object argument) {
        List<Object> args = new ArrayList<>(Arrays.asList(captured));
        args.add(argument);
        try { return new Outcome(method.invokeWithArguments(args), null); }
        catch (Throwable error) { return new Outcome(null, error.getClass()); }
    }

    private static Outcome generated(Function<Object, Object> fn, Object argument) {
        try { return new Outcome(fn.apply(argument), null); }
        catch (Throwable error) { return new Outcome(null, error.getClass()); }
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    private static void equal(Outcome actual, Outcome expected) {
        if (actual.failure != expected.failure) throw new AssertionError("Original failure class differs");
        if (actual.failure != null) return;
        if (actual.value == null || expected.value == null) {
            if (actual.value != expected.value) throw new AssertionError("Original null result differs");
            return;
        }
        if (actual.value.getClass() != expected.value.getClass())
            throw new AssertionError("Original result class differs");
        if (actual.value instanceof MapEncoder a && expected.value instanceof MapEncoder b) {
            List<?> left = a.keys(JsonOps.INSTANCE).map(Objects::toString).toList();
            List<?> right = b.keys(JsonOps.INSTANCE).map(Objects::toString).toList();
            if (!left.equals(right)) throw new AssertionError("Original encoder key result differs");
        }
    }

    @SuppressWarnings("unchecked")
    public static void main(String[] args) throws Throwable {
        Class<?> host = RecordCodecBuilder.Instance.class;
        MethodHandles.Lookup original = MethodHandles.privateLookupIn(host, MethodHandles.lookup());
        MethodHandles.Lookup hidden = original.defineHiddenClass(Files.readAllBytes(Path.of(args[0])), true,
                MethodHandles.Lookup.ClassOption.NESTMATE, MethodHandles.Lookup.ClassOption.STRONG);
        Method declaration = Arrays.stream(hidden.lookupClass().getDeclaredMethods())
                .filter(m -> m.getName().equals("$capture")).findFirst().orElseThrow();
        MethodHandle factory = hidden.findStatic(hidden.lookupClass(), "$capture",
                MethodType.methodType(declaration.getReturnType(), declaration.getParameterTypes()));
        MethodHandle target = original.findVirtual(host, args[1],
                MethodType.fromMethodDescriptorString(args[2], host.getClassLoader()));
        Object[] captured = new Object[declaration.getParameterCount()];
        for (int i = 0; i < captured.length; ++i) captured[i] = value(declaration.getParameterTypes()[i], i);
        Class<?> dynamic = MethodType.fromMethodDescriptorString("(" + args[3] + ")V", host.getClassLoader()).parameterType(0);
        Object argument = value(dynamic, 99);
        Function<Object, Object> fn = (Function<Object, Object>) factory.invokeWithArguments(captured);
        for (int i = 0; i < captured.length; ++i) {
            Field field = hidden.lookupClass().getDeclaredField("c" + i);
            field.setAccessible(true);
            if (field.get(fn) != captured[i]) throw new AssertionError("Original capture identity/order differs");
        }
        if (factory.invokeWithArguments(captured) == fn) throw new AssertionError("Factory did not allocate a fresh object");
        int cases = 1;
        equal(generated(fn, argument), original(target, captured, argument));
        cases++;
        for (int i = 0; i < captured.length; ++i) {
            Object[] nullable = captured.clone();
            nullable[i] = null;
            Function<Object, Object> next = (Function<Object, Object>) factory.invokeWithArguments(nullable);
            Outcome actual = generated(next, argument);
            equal(actual, original(target, nullable, argument));
            if (i == 0 && actual.failure != NullPointerException.class)
                throw new AssertionError("Null original private receiver did not throw");
            cases++;
        }
        equal(generated(fn, null), original(target, captured, null));
        cases++;
        System.out.println("{\"verified\":true,\"cases\":" + cases + ",\"reference_only\":true}");
    }
}
