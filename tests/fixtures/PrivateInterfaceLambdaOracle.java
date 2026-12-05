import com.mojang.serialization.Codec;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;
import java.util.function.Supplier;

/** Development reference for the emitted Class; never a game runtime. */
public final class PrivateInterfaceLambdaOracle {
    public static void main(String[] args) throws Throwable {
        MethodHandles.Lookup host = MethodHandles.privateLookupIn(Codec.class, MethodHandles.lookup());
        MethodHandles.Lookup hidden = host.defineHiddenClass(Files.readAllBytes(Path.of(args[0])), true,
                MethodHandles.Lookup.ClassOption.NESTMATE, MethodHandles.Lookup.ClassOption.STRONG);
        MethodHandle factory = hidden.findStatic(hidden.lookupClass(), "$capture",
                MethodType.methodType(Supplier.class, Codec.class, String.class));
        MethodHandle original = host.findVirtual(Codec.class, args[1],
                MethodType.methodType(String.class, String.class));
        Field first = hidden.lookupClass().getDeclaredField("c0");
        Field second = hidden.lookupClass().getDeclaredField("c1");
        first.setAccessible(true);
        second.setAccessible(true);
        int cases = 0;
        for (Codec<?> codec : new Codec<?>[]{Codec.FLOAT, Codec.INT, Codec.STRING}) {
            for (String name : new String[]{"", "value", "x:y", "中文", "\uD83D\uDE00", null}) {
                Supplier<?> value = (Supplier<?>) factory.invoke(codec, name);
                Object expected = original.invoke(codec, name);
                if (!Objects.equals(value.get(), expected) || first.get(value) != codec || second.get(value) != name)
                    throw new AssertionError("Original private interface result/capture mismatch");
                if (factory.invoke(codec, name) == value)
                    throw new AssertionError("Generated factory must allocate a fresh object");
                if (name != null && !Objects.equals(value.get(), codec.fieldOf(name).toString()))
                    throw new AssertionError("Original fieldOf formatting differs");
                cases++;
            }
        }
        Supplier<?> nullReceiver = (Supplier<?>) factory.invoke((Codec<?>) null, "receiver");
        if (first.get(nullReceiver) != null)
            throw new AssertionError("Null captured receiver changed");
        try {
            nullReceiver.get();
            throw new AssertionError("Null private-interface receiver was accepted");
        } catch (NullPointerException expected) {
            cases++;
        }
        System.out.println("{\"verified\":true,\"cases\":" + cases
                + ",\"reference_only\":true,\"original_game_executed\":false}");
    }
}
