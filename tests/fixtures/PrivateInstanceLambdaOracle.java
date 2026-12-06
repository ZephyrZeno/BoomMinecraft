import com.mojang.serialization.Codec;
import com.mojang.serialization.MapCodec;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;
import java.util.function.Supplier;

/** Development reference for emitted private REF5 Class bytes, never a game runtime. */
public final class PrivateInstanceLambdaOracle {
    public static void main(String[] args) throws Throwable {
        MethodHandles.Lookup host = MethodHandles.privateLookupIn(MapCodec.class, MethodHandles.lookup());
        MethodHandles.Lookup hidden = host.defineHiddenClass(Files.readAllBytes(Path.of(args[0])), true,
                MethodHandles.Lookup.ClassOption.NESTMATE, MethodHandles.Lookup.ClassOption.STRONG);
        if (!hidden.lookupClass().isHidden() || !hidden.lookupClass().isNestmateOf(MapCodec.class)
                || !Modifier.isPrivate(MapCodec.class.getDeclaredMethod(args[1]).getModifiers()))
            throw new AssertionError("Original private declaration and hidden lookup nest required");
        MethodHandle factory = hidden.findStatic(hidden.lookupClass(), "$capture",
                MethodType.methodType(Supplier.class, MapCodec.class));
        MethodHandle original = host.findVirtual(MapCodec.class, args[1], MethodType.methodType(String.class));
        Field capture = hidden.lookupClass().getDeclaredField("c0");
        capture.setAccessible(true);
        int cases = 1;
        for (MapCodec<?> receiver : new MapCodec<?>[]{
                Codec.STRING.fieldOf("text"), Codec.INT.fieldOf("number"), Codec.BOOL.fieldOf("flag"),
                Codec.STRING.fieldOf("中文"), Codec.STRING.fieldOf("\uD83D\uDE00")}) {
            Supplier<?> value = (Supplier<?>) factory.invoke(receiver);
            Object expected = original.invoke(receiver);
            Object firstResult = value.get();
            Object secondResult = value.get();
            if (capture.get(value) != receiver || !Objects.equals(firstResult, expected)
                    || !Objects.equals(secondResult, expected) || factory.invoke(receiver) == value)
                throw new AssertionError("Private REF5 capture, original result or factory identity mismatch");
            cases++;
        }
        Supplier<?> nullReceiver = (Supplier<?>) factory.invoke((MapCodec<?>) null);
        if (capture.get(nullReceiver) != null)
            throw new AssertionError("Captured null receiver changed");
        try {
            nullReceiver.get();
            throw new AssertionError("Null private receiver accepted");
        } catch (NullPointerException expected) {
            cases++;
        }
        System.out.println("{\"verified\":true,\"cases\":" + cases
                + ",\"reference_only\":true,\"original_game_executed\":false}");
    }
}
