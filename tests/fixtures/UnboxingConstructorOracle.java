import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.function.BiFunction;
import org.joml.AxisAngle4f;
import org.joml.Vector3f;

/** Public-constructor bytecode reference; Minecraft is absent from classpath. */
public final class UnboxingConstructorOracle {
    public static void main(String[] args) throws Throwable {
        var lookup = MethodHandles.lookup().defineHiddenClass(Files.readAllBytes(Path.of(args[0])), true,
                MethodHandles.Lookup.ClassOption.NESTMATE, MethodHandles.Lookup.ClassOption.STRONG);
        var factory = lookup.findStatic(lookup.lookupClass(), "$capture", MethodType.methodType(BiFunction.class));
        BiFunction<Object, Object, Object> adapter = (BiFunction<Object, Object, Object>) factory.invoke();
        Vector3f axis = new Vector3f(1.25f, -2.5f, 3.75f);
        int cases = 0;
        for (int bits : new int[]{0, 0x80000000, 0x3f800000, 0xbf800000, 0x7f800000,
                0xff800000, 1, 0x7fc12345, 0x7fa12345, 0x7f7fffff}) {
            float angle = Float.intBitsToFloat(bits);
            AxisAngle4f actual = (AxisAngle4f) adapter.apply(angle, axis);
            AxisAngle4f expected = new AxisAngle4f(angle, axis);
            if (Float.floatToRawIntBits(actual.angle) != Float.floatToRawIntBits(expected.angle)
                    || Float.floatToRawIntBits(actual.x) != Float.floatToRawIntBits(expected.x)
                    || Float.floatToRawIntBits(actual.y) != Float.floatToRawIntBits(expected.y)
                    || Float.floatToRawIntBits(actual.z) != Float.floatToRawIntBits(expected.z))
                throw new AssertionError("Actual constructor fields differ");
            if (actual == adapter.apply(angle, axis))
                throw new AssertionError("Constructor result must be newly allocated");
            cases++;
        }
        for (Object[] values : new Object[][]{{null, axis}, {1.0f, null}}) {
            try {
                adapter.apply(values[0], values[1]);
                throw new AssertionError("Expected null failure");
            } catch (NullPointerException expected) {
                cases++;
            }
        }
        try {
            adapter.apply("wrong", axis);
            throw new AssertionError("Expected cast failure");
        } catch (ClassCastException expected) {
            cases++;
        }
        System.out.println("{\"verified\":true,\"cases\":" + cases
                + ",\"reference_only\":true,\"original_game_executed\":false}");
    }
}
