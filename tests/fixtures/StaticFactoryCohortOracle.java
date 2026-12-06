package boom.development;

import com.google.gson.*;
import java.lang.invoke.*;
import java.lang.reflect.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;

/** Development Class/factory oracle. Original business SAM targets are never invoked. */
public final class StaticFactoryCohortOracle {
    private static final int[] INTS = {0, -1, Integer.MIN_VALUE, Integer.MAX_VALUE, 1, 0x12345678};
    private static final int[] FLOATS = {0, 0x80000000, 0x3f800000, 0xbf800000, 0x7f800000, 0xff800000, 0x7fc01234, 0x7fa00001, 1, 0x007fffff, 0x00800000, 0x7f7fffff};

    private static MethodHandles.Lookup trusted() throws Exception {
        Field field = MethodHandles.Lookup.class.getDeclaredField("IMPL_LOOKUP");
        field.setAccessible(true); return (MethodHandles.Lookup) field.get(null);
    }
    private static String classHash(Class<?> type) throws Exception {
        try (var input = type.getResourceAsStream("/" + type.getName().replace('.', '/') + ".class")) {
            if (input == null) throw new AssertionError("Original Class resource missing: " + type.getName());
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(input.readAllBytes()));
        }
    }
    private static void expectFailure(Class<? extends Throwable> expected, MethodHandle target, List<Object> args) throws Throwable {
        try { target.invokeWithArguments(args); }
        catch (Throwable error) { if (expected.isInstance(error)) return; throw error; }
        throw new AssertionError("Expected " + expected.getName());
    }

    public static void main(String[] args) throws Throwable {
        JsonArray manifest = JsonParser.parseString(Files.readString(Path.of(args[0]))).getAsJsonArray();
        MethodHandles.Lookup privileged = trusted(); ClassLoader loader = StaticFactoryCohortOracle.class.getClassLoader();
        JsonArray results = new JsonArray(); int total = 0;
        for (JsonElement item : manifest) {
            JsonObject row = item.getAsJsonObject(); int cp = row.get("CP").getAsInt(), cases = 0;
            Class<?> host = Class.forName(row.get("host").getAsString().replace('/', '.'), false, loader);
            Class<?> owner = Class.forName(row.get("owner").getAsString().replace('/', '.'), false, loader);
            MethodHandles.Lookup lookup = MethodHandles.privateLookupIn(host, host.getModule().isNamed() ? privileged : MethodHandles.lookup());
            if (!lookup.hasFullPrivilegeAccess()) throw new AssertionError("No full host lookup: " + host);
            MethodHandles.Lookup hidden = lookup.defineHiddenClass(Files.readAllBytes(Path.of(row.get("class_file").getAsString())), false, MethodHandles.Lookup.ClassOption.NESTMATE, MethodHandles.Lookup.ClassOption.STRONG);
            Class<?> type = hidden.lookupClass();
            if (!type.isHidden() || type.getNestHost() != host.getNestHost() || type.getModule() != host.getModule() || type.getClassLoader() != host.getClassLoader() || type.getSuperclass() != Object.class)
                throw new AssertionError("Hidden identity/module/loader/nest mismatch: " + host + " CP" + cp);
            Method declaration = Arrays.stream(type.getDeclaredMethods()).filter(m -> m.getName().equals("$capture")).findFirst().orElseThrow();
            MethodHandle factory = hidden.findStatic(type, "$capture", MethodType.methodType(declaration.getReturnType(), declaration.getParameterTypes()));
            MethodType samType = MethodType.fromMethodDescriptorString(row.get("sam_descriptor").getAsString(), loader);
            MethodHandle sam = hidden.findVirtual(type, row.get("sam_name").getAsString(), samType);
            JsonArray descriptors = row.getAsJsonArray("captures"); Object closure = null;
            for (int variant = 0; variant < row.get("variants").getAsInt(); ++variant) {
                Object[] captured = new Object[descriptors.size()];
                for (int i = 0; i < captured.length; ++i) {
                    String descriptor = descriptors.get(i).getAsString();
                    if (descriptor.equals("I")) captured[i] = INTS[(variant + i) % INTS.length];
                    else if (descriptor.equals("F")) captured[i] = Float.intBitsToFloat(FLOATS[(variant + i) % FLOATS.length]);
                }
                closure = factory.invokeWithArguments(captured);
                if (closure == null || closure == factory.invokeWithArguments(captured)) throw new AssertionError("Factory allocation identity: " + host + " CP" + cp);
                for (int i = 0; i < captured.length; ++i) {
                    Field field = type.getDeclaredField("c" + i);
                    if (!field.isSynthetic() || !Modifier.isPrivate(field.getModifiers()) || !Modifier.isFinal(field.getModifiers())) throw new AssertionError("Capture declaration");
                    Object value = hidden.findGetter(type, field.getName(), field.getType()).invoke(closure);
                    if (field.getType() == float.class) {
                        if (Float.floatToRawIntBits((Float) value) != Float.floatToRawIntBits((Float) captured[i])) throw new AssertionError("Float bits changed");
                    } else if (!Objects.equals(value, captured[i])) throw new AssertionError("Capture changed");
                }
                cases++;
            }
            List<Object> nullReceiver = new ArrayList<>(Collections.nCopies(1 + samType.parameterCount(), null));
            expectFailure(NullPointerException.class, sam, nullReceiver); cases++;
            JsonArray erased = row.getAsJsonArray("sam_arguments"), instantiated = row.getAsJsonArray("instantiated_arguments");
            for (int i = 0; i < erased.size(); ++i) {
                if (!erased.get(i).getAsString().equals("Ljava/lang/Object;") || instantiated.get(i).getAsString().equals("Ljava/lang/Object;")) continue;
                List<Object> wrong = new ArrayList<>(Collections.nCopies(1 + samType.parameterCount(), null)); wrong.set(0, closure); wrong.set(i + 1, new Object());
                expectFailure(ClassCastException.class, sam, wrong); cases++;
            }
            if (cases != row.get("expected_cases").getAsInt()) throw new AssertionError("Missing factory cases");
            JsonObject result = new JsonObject(); result.addProperty("host", row.get("host").getAsString()); result.addProperty("CP", cp); result.addProperty("cases", cases); result.addProperty("host_sha256", classHash(host)); result.addProperty("owner_sha256", classHash(owner)); result.addProperty("module", host.getModule().isNamed() ? host.getModule().getName() : "unnamed"); result.addProperty("bootstrap_loader", host.getClassLoader() == null); results.add(result); total += cases;
        }
        JsonObject result = new JsonObject(); result.addProperty("verified", true); result.addProperty("cases", total); result.add("sites", results); result.addProperty("original_business_SAM_targets_executed", false); result.addProperty("development_reference_only", true); System.out.println(result);
    }
}
