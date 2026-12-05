package boom.reference;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

/** Development-only JVM oracle for generated Class bytes; never a game host. */
public final class InitializerLambdaReference {
    private static int checks;
    private static void check(boolean value) { checks++; if (!value) throw new AssertionError(checks); }
    private static void failure(Class<? extends Throwable> kind, Runnable call) {
        checks++;
        try { call.run(); }
        catch (Throwable error) { if (kind.isInstance(error)) return; throw new AssertionError(error); }
        throw new AssertionError("Expected " + kind.getName());
    }
    private static void sameFloatFields(Object left, Object right) throws Exception {
        check(left.getClass() == right.getClass()); int count = 0;
        for (Field field : left.getClass().getFields()) {
            if (field.getType() == float.class && !Modifier.isStatic(field.getModifiers())) {
                check(Float.floatToRawIntBits(field.getFloat(left)) == Float.floatToRawIntBits(field.getFloat(right))); count++;
            }
        }
        check(count == 4);
    }
    @SuppressWarnings("unchecked")
    public static void main(String[] args) throws Throwable {
        Path directory = Path.of(args[0]);
        Class<?> host = Class.forName("axw", false, ClassLoader.getSystemClassLoader());
        MethodHandles.Lookup lookup = MethodHandles.privateLookupIn(host, MethodHandles.lookup());
        Map<Integer, Function<Object, Object>> functions = new HashMap<>();
        try (var files = Files.list(directory)) {
            for (Path path : files.filter(p -> p.getFileName().toString().endsWith(".class")).sorted().toList()) {
                int cp = Integer.parseInt(path.getFileName().toString().replace(".class", ""));
                var hidden = lookup.defineHiddenClass(Files.readAllBytes(path), false,
                    MethodHandles.Lookup.ClassOption.NESTMATE, MethodHandles.Lookup.ClassOption.STRONG);
                Class<?> type = hidden.lookupClass();
                check(type.isHidden()); check(type.getNestHost() == host.getNestHost()); check(type.getDeclaredFields().length == 0);
                var factory = hidden.findStatic(type, "$capture", MethodType.methodType(Function.class));
                Function<Object, Object> first = (Function<Object, Object>) factory.invokeExact();
                Function<Object, Object> second = (Function<Object, Object>) factory.invokeExact();
                check(first != second); check(first.getClass() == type); functions.put(cp, first);
            }
        }
        check(functions.size() == 40);
        Class<?> axis = Class.forName("org.joml.AxisAngle4f");
        Class<?> quaternion = Class.forName("org.joml.Quaternionf");
        Class<?> quaternionInterface = Class.forName("org.joml.Quaternionfc");
        Object angle = axis.getConstructor(float.class, float.class, float.class, float.class).newInstance(0.75f, 0f, 1f, 0f);
        Object directQuaternion = quaternion.getConstructor(axis).newInstance(angle);
        sameFloatFields(functions.get(1446).apply(angle), directQuaternion);
        Object q = quaternion.getConstructor().newInstance();
        Object directAxis = axis.getConstructor(quaternionInterface).newInstance(q);
        sameFloatFields(functions.get(1453).apply(q), directAxis);
        for (int cp : new int[] {1446, 1453}) {
            failure(NullPointerException.class, () -> functions.get(cp).apply(null));
            failure(ClassCastException.class, () -> functions.get(cp).apply(new Object()));
        }
        for (int value : new int[] {-128, -1, 0, 1, 127}) {
            Object result = functions.get(1489).apply(Byte.valueOf((byte) value));
            check(result.getClass() == Integer.class); check(result.equals(Integer.valueOf(value & 255)));
        }
        failure(NullPointerException.class, () -> functions.get(1489).apply(null));
        failure(ClassCastException.class, () -> functions.get(1489).apply(Integer.valueOf(1)));
        for (int value : new int[] {0, 65, 0xd800, 0x1f600, 0x10ffff})
            check(functions.get(1664).apply(Integer.valueOf(value)).equals(Character.toString(value)));
        failure(NullPointerException.class, () -> functions.get(1664).apply(null));
        failure(ClassCastException.class, () -> functions.get(1664).apply("65"));
        for (int value : new int[] {-1, 0x110000}) failure(IllegalArgumentException.class, () -> functions.get(1664).apply(Integer.valueOf(value)));
        failure(NullPointerException.class, () -> functions.get(1582).apply(null));
        failure(ClassCastException.class, () -> functions.get(1582).apply(new Object()));
        System.out.println("INITIALIZER_CLASS_REFERENCE_PASS sites=" + functions.size() + " checks=" + checks);
    }
}
