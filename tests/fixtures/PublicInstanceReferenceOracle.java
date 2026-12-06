package boom.development;

import com.google.gson.*;
import com.mojang.authlib.GameProfile;
import com.mojang.authlib.properties.Property;
import com.mojang.authlib.properties.PropertyMap;
import com.mojang.datafixers.util.Pair;
import java.lang.invoke.*;
import java.lang.reflect.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.time.temporal.TemporalAccessor;
import java.util.*;

/** Development JDK oracle with local synthetic inputs; no login or game run. */
public final class PublicInstanceReferenceOracle {
    private record Outcome(Object value, Class<?> failure) {}
    private static int overrideCalls;
    private static final class Profile extends GameProfile {
        private final boolean throwing;
        Profile(boolean throwing) { super(new UUID(0, 1), "BaseFixture"); this.throwing = throwing; }
        private void entered() { overrideCalls++; if (throwing) throw new IllegalStateException("fixture-override"); }
        @Override public UUID getId() { entered(); return new UUID(0, 99); }
        @Override public String getName() { entered(); return "OverriddenFixture"; }
        @Override public PropertyMap getProperties() {
            entered(); PropertyMap properties = new PropertyMap();
            properties.put("override", new Property("override", "value")); return properties;
        }
    }
    private static final class Message extends Exception {
        private final boolean throwing;
        Message(boolean throwing) { super("base-message"); this.throwing = throwing; }
        @Override public String getMessage() {
            overrideCalls++; if (throwing) throw new IllegalStateException("fixture-message");
            return "overridden-message";
        }
    }
    private static final class Values extends ArrayList<Object> {
        private final boolean throwing;
        Values(boolean throwing) { this.throwing = throwing; }
        @Override public boolean isEmpty() {
            overrideCalls++; if (throwing) throw new IllegalStateException("fixture-list");
            return false;
        }
    }

    private static String classHash(Class<?> type) throws Exception {
        try (var input = type.getResourceAsStream("/" + type.getName().replace('.', '/') + ".class")) {
            if (input == null) throw new AssertionError("Missing original Class");
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(input.readAllBytes()));
        }
    }
    private static Object sample(Class<?> type, String mode) {
        if (mode.equals("null")) return null;
        if (mode.equals("wrong")) return new Object();
        boolean alternate = mode.equals("alternate"), throwing = mode.equals("throw");
        if (type == DateTimeFormatter.class) return DateTimeFormatter.ISO_INSTANT;
        if (type == TemporalAccessor.class) return alternate ? Instant.parse("2020-01-02T03:04:05Z") : Instant.EPOCH;
        if (type == GameProfile.class) return mode.equals("override") || throwing ? new Profile(throwing) : new GameProfile(new UUID(0, alternate ? 2 : 1), alternate ? "OtherFixture" : "Fixture");
        if (type == Property.class) return new Property(alternate ? "other" : "name", alternate ? "other-value" : "value");
        if (type == Exception.class) return mode.equals("override") || throwing ? new Message(throwing) : new Exception(alternate ? null : "fixture-message");
        if (type == List.class) return mode.equals("override") || throwing ? new Values(throwing) : alternate ? new ArrayList<>() : new ArrayList<>(List.of("value"));
        if (type == Pair.class) return alternate ? Pair.of(null, "other") : Pair.of("first", "second");
        throw new AssertionError("Unsupported input type: " + type);
    }
    private static Object normalize(Object value) {
        if (value instanceof PropertyMap properties) {
            TreeMap<String, List<String>> result = new TreeMap<>();
            properties.asMap().forEach((key, entries) -> result.put(key, entries.stream().map(p -> p.name() + ":" + p.value()).toList()));
            return result;
        }
        return value;
    }
    private static Outcome invoke(MethodHandle target, List<Object> arguments) {
        try { return new Outcome(normalize(target.invokeWithArguments(arguments)), null); }
        catch (Throwable error) { return new Outcome(null, error.getClass()); }
    }

    public static void main(String[] args) throws Throwable {
        JsonArray manifest = JsonParser.parseString(Files.readString(Path.of(args[0]))).getAsJsonArray();
        JsonArray sites = new JsonArray(); int total = 0;
        for (JsonElement item : manifest) {
            JsonObject row = item.getAsJsonObject(); int cp = row.get("CP").getAsInt();
            ClassLoader loader = PublicInstanceReferenceOracle.class.getClassLoader();
            Class<?> host = Class.forName(row.get("host").getAsString().replace('/', '.'), false, loader);
            Class<?> owner = Class.forName(row.get("owner").getAsString().replace('/', '.'), false, loader);
            MethodHandles.Lookup lookup = MethodHandles.privateLookupIn(host, MethodHandles.lookup());
            MethodHandles.Lookup hidden = lookup.defineHiddenClass(Files.readAllBytes(Path.of(row.get("class_file").getAsString())), true, MethodHandles.Lookup.ClassOption.NESTMATE, MethodHandles.Lookup.ClassOption.STRONG);
            Method declaration = Arrays.stream(hidden.lookupClass().getDeclaredMethods()).filter(m -> m.getName().equals("$capture")).findFirst().orElseThrow();
            MethodHandle factory = hidden.findStatic(hidden.lookupClass(), "$capture", MethodType.methodType(declaration.getReturnType(), declaration.getParameterTypes()));
            MethodHandle generated = hidden.findVirtual(hidden.lookupClass(), row.get("sam_name").getAsString(), MethodType.fromMethodDescriptorString(row.get("sam_descriptor").getAsString(), loader));
            MethodHandle original = lookup.findVirtual(owner, row.get("implementation_name").getAsString(), MethodType.fromMethodDescriptorString(row.get("implementation_descriptor").getAsString(), loader));
            Class<?>[] dynamicTypes = MethodType.fromMethodDescriptorString(row.get("instantiated_descriptor").getAsString(), loader).parameterArray();
            int cases = 0, successes = 0, overrides = 0;
            for (JsonElement capMode : row.getAsJsonArray("capture_modes"))
              for (JsonElement caseItem : row.getAsJsonArray("argument_cases")) {
                JsonArray modes = caseItem.getAsJsonArray();
                Object[] actualCaptures = new Object[declaration.getParameterCount()], expectedCaptures = new Object[actualCaptures.length];
                for (int i = 0; i < actualCaptures.length; ++i) {
                    actualCaptures[i] = sample(declaration.getParameterTypes()[i], capMode.getAsString());
                    expectedCaptures[i] = sample(declaration.getParameterTypes()[i], capMode.getAsString());
                }
                Object closure = factory.invokeWithArguments(actualCaptures);
                if (factory.invokeWithArguments(actualCaptures) == closure) throw new AssertionError("Factory identity reused: " + cp);
                for (int i = 0; i < actualCaptures.length; ++i) {
                    Field field = hidden.lookupClass().getDeclaredField("c" + i); field.setAccessible(true);
                    if (field.get(closure) != actualCaptures[i]) throw new AssertionError("Capture changed: " + cp);
                }
                List<Object> actualArgs = new ArrayList<>(), expectedArgs = new ArrayList<>(Arrays.asList(expectedCaptures)); actualArgs.add(closure);
                boolean badCast = false;
                for (int i = 0; i < dynamicTypes.length; ++i) {
                    String mode = modes.get(i).getAsString(); actualArgs.add(sample(dynamicTypes[i], mode));
                    try { expectedArgs.add(dynamicTypes[i].cast(sample(dynamicTypes[i], mode))); }
                    catch (ClassCastException error) { badCast = true; }
                }
                int start = overrideCalls; Outcome actual = invoke(generated, actualArgs); int actualOverrides = overrideCalls - start;
                start = overrideCalls; Outcome expected = badCast ? new Outcome(null, ClassCastException.class) : invoke(original, expectedArgs);
                int expectedOverrides = overrideCalls - start;
                if (!actual.equals(expected) || actualOverrides != expectedOverrides)
                    throw new AssertionError("Instance result/failure/override differs at CP" + cp + " " + capMode + " " + modes + ": " + actual + " / " + expected);
                if (actual.failure == null) successes++; overrides += actualOverrides; cases++;
              }
            if (cases != row.get("expected_cases").getAsInt() || successes == 0 || row.get("override_expected").getAsBoolean() && overrides == 0)
                throw new AssertionError("Missing observations: CP" + cp);
            JsonObject result = new JsonObject(); result.addProperty("CP", cp); result.addProperty("cases", cases); result.addProperty("successful_observations", successes); result.addProperty("override_observations", overrides); result.addProperty("host_sha256", classHash(host)); result.addProperty("owner_sha256", classHash(owner)); sites.add(result); total += cases;
        }
        JsonObject result = new JsonObject(); result.addProperty("verified", true); result.addProperty("cases", total); result.add("sites", sites); result.addProperty("development_reference_only", true); System.out.println(result);
    }
}
