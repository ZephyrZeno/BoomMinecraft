package fixtures;

import java.lang.invoke.MethodHandles;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/** Development-only reference for the private native, never a game runtime. */
public final class SimpleBinaryNameFixture {
    public static final class Member {}
    public static final class $Unusual$Name {}
    public static final class 中文 {}
    private static final class Loader extends ClassLoader {
        Class<?> define(byte[] bytes) { return defineClass(null, bytes, 0, bytes.length); }
    }
    private record Sample(Class<?> type, byte[] bytes) {}
    private static byte[] bytes(Class<?> type) throws Exception {
        try (var in = type.getResourceAsStream("/" + type.getName().replace('.', '/') + ".class")) {
            if (in == null) throw new AssertionError(type);
            return in.readAllBytes();
        }
    }
    private static String hex(String value) {
        if (value == null) return "null";
        var out = new StringBuilder("\"");
        for (int i = 0; i < value.length(); i++) {
            String digit = Integer.toHexString(value.charAt(i));
            out.append("0".repeat(4 - digit.length())).append(digit);
        }
        return out.append('"').toString();
    }
    public static void main(String[] args) throws Exception {
        Path output = Path.of(args[0]);
        Files.createDirectories(output);
        Method nativeQuery = Class.class.getDeclaredMethod("getSimpleBinaryName0");
        nativeQuery.setAccessible(true);
        var coder = String.class.getDeclaredField("coder");
        coder.setAccessible(true);
        List<Sample> samples = new ArrayList<>();
        for (Class<?> type : List.of(SimpleBinaryNameFixture.class, Member.class,
                $Unusual$Name.class, 中文.class, Simple$DollarTop.class)) {
            samples.add(new Sample(type, bytes(type)));
        }
        class Local {}
        Class<?> local = Local.class;
        Class<?> anonymous = new Runnable() { public void run() {} }.getClass();
        samples.add(new Sample(local, bytes(local)));
        samples.add(new Sample(anonymous, bytes(anonymous)));
        for (Class<?> type : List.of(int.class, void.class, int[].class, Member[][].class)) {
            samples.add(new Sample(type, null));
        }
        byte[] hiddenBytes = bytes(Member.class);
        samples.add(new Sample(MethodHandles.lookup().defineHiddenClass(hiddenBytes, false).lookupClass(), hiddenBytes));
        for (int i = 1; i < args.length; i++) {
            byte[] data = Files.readAllBytes(Path.of(args[i]));
            samples.add(new Sample(new Loader().define(data), data));
        }
        for (int i = 0; i < samples.size(); i++) {
            Sample sample = samples.get(i);
            String a = (String) nativeQuery.invoke(sample.type());
            String b = (String) nativeQuery.invoke(sample.type());
            if (sample.bytes() != null) Files.write(output.resolve(i + ".class"), sample.bytes());
            System.out.println("{\"id\":" + i + ",\"primitive\":" + sample.type().isPrimitive()
                    + ",\"array\":" + sample.type().isArray() + ",\"hidden\":" + sample.type().isHidden()
                    + ",\"utf16\":" + hex(a) + ",\"fresh\":" + (a == null || a != b)
                    + ",\"coder\":" + (a == null ? -1 : coder.getByte(a)) + "}");
        }
    }
}
final class Simple$DollarTop {}
