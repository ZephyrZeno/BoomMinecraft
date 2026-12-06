package boom.development;

import com.google.gson.*;
import com.mojang.authlib.GameProfile;
import com.mojang.authlib.properties.Property;
import com.mojang.authlib.properties.PropertyMap;
import com.mojang.datafixers.kinds.App;
import com.mojang.datafixers.util.Either;
import com.mojang.datafixers.util.Pair;
import com.mojang.serialization.*;
import com.mojang.serialization.codecs.RecordCodecBuilder;
import java.lang.invoke.*;
import java.lang.reflect.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoField;
import java.time.temporal.TemporalAccessor;
import java.time.temporal.TemporalQueries;
import java.util.*;
import java.util.function.*;
import java.util.regex.PatternSyntaxException;
import java.util.stream.Stream;

/** Development-only original-target oracle; no game session or account files. */
public final class StaticReferenceCohortOracle {
    private record Outcome(Object value, Class<?> failure) {}
    private static final int[] INTS = {0, -1, Integer.MIN_VALUE, Integer.MAX_VALUE, 1, 0x12345678};

    private static String classHash(Class<?> type) throws Exception {
        try (var input = type.getResourceAsStream("/" + type.getName().replace('.', '/') + ".class")) {
            if (input == null) throw new AssertionError("Missing original Class resource");
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(input.readAllBytes()));
        }
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private static Object sample(Class<?> type, int cp, int index, boolean alternate, String functionMode) throws Throwable {
        if (type == String.class) return alternate ? "bad-date" : "2020-01-02T03:04:05Z";
        if (type == Integer.class) return alternate ? -1 : 5;
        if (type == Object.class) return alternate ? "alternate" : "value";
        if (type == DateTimeFormatter.class) return DateTimeFormatter.ISO_INSTANT;
        if (type == Codec.class) return Codec.STRING;
        if (type == PatternSyntaxException.class) return new PatternSyntaxException("fixture", "[", 1);
        if (type == Map.class) return alternate ? Map.of() : Map.of("first", "value", "second", "other");
        if (type == Collection.class) return alternate ? List.of() : List.of("first", "second");
        if (type == List.class) {
            if (alternate) return List.of();
            int width = cp == 1267 ? 16 : cp == 1339 || cp == 1353 ? 4 : cp == 1368 ? 3 : 0;
            if (width == 0) return List.of("first", "second");
            List<Float> values = new ArrayList<>();
            for (int i = 0; i < width; ++i) values.add(i == 3 ? 1.0f : (float) i);
            return values;
        }
        if (type == Optional.class) return alternate ? Optional.of("signature") : Optional.empty();
        if (type == Pair.class) return Pair.of("first", "second");
        if (type == Either.class) return alternate ? Either.right("right") : Either.left("left");
        if (type == RecordCodecBuilder.Instance.class) return RecordCodecBuilder.instance();
        if (type == GameProfile.class) return new GameProfile(new UUID(0, alternate ? 2 : 1), "SourceFixture");
        if (type == PropertyMap.class) {
            PropertyMap values = new PropertyMap();
            values.put("fixture", new Property("fixture", "value"));
            return values;
        }
        if (type == Property.class) return new Property("fixture", "value", alternate ? "signature" : null);
        if (type == Function.class) {
            if (functionMode.equals("null")) return null;
            return (Function<Object, Object>) value -> {
                if (functionMode.equals("throw")) throw new IllegalStateException("fixture-function");
                return value;
            };
        }
        if (type == BiFunction.class) {
            if (functionMode.equals("null")) return null;
            return (BiFunction<Object, Object, Object>) (left, right) -> {
                if (functionMode.equals("throw")) throw new IllegalStateException("fixture-bifunction");
                return DataResult.success(Pair.of(left, right));
            };
        }
        if (type == IntFunction.class) {
            if (functionMode.equals("null")) return null;
            return (IntFunction<Object>) value -> {
                if (functionMode.equals("throw")) throw new IllegalStateException("fixture-intfunction");
                return "value-" + value;
            };
        }
        if (type == ToIntFunction.class) {
            if (functionMode.equals("null")) return null;
            return (ToIntFunction<Object>) value -> {
                if (functionMode.equals("throw")) throw new IllegalStateException("fixture-tointfunction");
                return 5;
            };
        }
        if (type.getName().equals("akr")) return type.getMethod("a", String.class).invoke(null, alternate ? "minecraft:other" : "minecraft:fixture");
        if (type.getName().equals("jq")) {
            // This is an input interface peer; original validation Code still runs.
            return Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, (proxy, method, argv) -> {
                if (method.getName().equals("c") && method.getParameterCount() == 0)
                    return Either.right(alternate ? List.of() : List.of("fixture"));
                if (method.getName().equals("toString")) return "fixture-holder-set";
                if (method.getName().equals("hashCode")) return 1;
                if (method.getName().equals("equals")) return proxy == argv[0];
                if (method.getReturnType() == Stream.class) return Stream.empty();
                if (method.getReturnType() == Optional.class) return Optional.empty();
                if (method.getReturnType() == int.class) return alternate ? 0 : 1;
                if (method.getReturnType() == boolean.class) return false;
                throw new AssertionError("Unexpected fixture interface call: " + method);
            });
        }
        throw new AssertionError("Unsupported typed fixture sample: " + type.getName());
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    private static Object normalize(Object value) throws Throwable {
        if (value == null) return null;
        if (value instanceof DataResult.Success<?> success) return Arrays.asList("success", normalize(success.value()));
        if (value instanceof DataResult<?> result) return Arrays.asList("error", result.error().map(error -> error.message()).orElse(null), normalize(result.resultOrPartial().orElse(null)));
        if (value instanceof Pair<?, ?> pair) return Arrays.asList("pair", normalize(pair.getFirst()), normalize(pair.getSecond()));
        if (value instanceof Either<?, ?> either) return either.map(left -> Arrays.asList("left", safeNormalize(left)), right -> Arrays.asList("right", safeNormalize(right)));
        if (value instanceof Optional<?> optional) return Arrays.asList("optional", normalize(optional.orElse(null)));
        if (value instanceof Collection<?> collection) {
            List<Object> values = new ArrayList<>();
            for (Object item : collection) values.add(normalize(item));
            return values;
        }
        if (value instanceof GameProfile profile) return Arrays.asList(profile.getId(), profile.getName(), normalize(profile.getProperties().values()));
        if (value instanceof RecordCodecBuilder<?, ?> builder) {
            MapCodec codec = RecordCodecBuilder.build((App) builder);
            Object encoded = codec.codec().encodeStart(JsonOps.INSTANCE, Pair.of("first", "second"));
            return Arrays.asList("record-builder-encoded", normalize(encoded));
        }
        if (value instanceof JsonElement element) return element;
        if (value instanceof TemporalAccessor temporal) {
            Map<String, Long> fields = new TreeMap<>();
            for (ChronoField field : ChronoField.values())
                if (temporal.isSupported(field)) fields.put(field.name(), temporal.getLong(field));
            return Arrays.asList(value.getClass().getName(), fields,
                    temporal.query(TemporalQueries.chronology()), temporal.query(TemporalQueries.zone()));
        }
        if (Proxy.isProxyClass(value.getClass())) return value.toString();
        if (value.getClass().getName().startsWith("org.joml.")) {
            String name = value.getClass().getSimpleName();
            if (name.equals("Matrix4f")) {
                float[] data = (float[]) value.getClass().getMethod("get", float[].class).invoke(value, (Object) new float[16]);
                List<Integer> bits = new ArrayList<>();
                for (float item : data) bits.add(Float.floatToRawIntBits(item));
                return Arrays.asList(name, bits);
            }
            List<Integer> bits = new ArrayList<>();
            for (String field : name.equals("Vector3f") ? List.of("x", "y", "z") : List.of("x", "y", "z", "w"))
                bits.add(Float.floatToRawIntBits(value.getClass().getField(field).getFloat(value)));
            return Arrays.asList(name, bits);
        }
        if (value.getClass().isRecord()) {
            List<Object> fields = new ArrayList<>();
            fields.add(value.getClass().getName());
            for (RecordComponent component : value.getClass().getRecordComponents()) {
                Method getter = component.getAccessor(); getter.setAccessible(true);
                fields.add(normalize(getter.invoke(value)));
            }
            return fields;
        }
        return value;
    }

    private static Object safeNormalize(Object value) {
        try { return normalize(value); }
        catch (Throwable error) { throw new IllegalStateException(error); }
    }

    private static Outcome invoke(MethodHandle call, List<Object> arguments) {
        try { return new Outcome(normalize(call.invokeWithArguments(arguments)), null); }
        catch (Throwable error) { return new Outcome(null, error.getClass()); }
    }

    private static Object[] captures(Class<?>[] types, int cp, int variant, String mode) throws Throwable {
        Object[] values = new Object[types.length];
        for (int i = 0; i < types.length; ++i) {
            if (types[i] == int.class) values[i] = INTS[(variant + i) % INTS.length];
            else if (mode.equals("null")) values[i] = null;
            else if (types[i] == String.class) values[i] = "field" + i;
            else values[i] = sample(types[i], cp, i, false, mode);
        }
        return values;
    }

    public static void main(String[] args) throws Throwable {
        JsonArray manifest = JsonParser.parseString(Files.readString(Path.of(args[0]))).getAsJsonArray();
        JsonArray result = new JsonArray();
        int total = 0;
        for (JsonElement element : manifest) {
            JsonObject row = element.getAsJsonObject(); int cp = row.get("CP").getAsInt();
            ClassLoader loader = StaticReferenceCohortOracle.class.getClassLoader();
            Class<?> host = Class.forName(row.get("host").getAsString().replace('/', '.'), false, loader);
            Class<?> owner = Class.forName(row.get("owner").getAsString().replace('/', '.'), false, loader);
            MethodHandles.Lookup lookup = MethodHandles.privateLookupIn(host, MethodHandles.lookup());
            MethodHandles.Lookup hidden = lookup.defineHiddenClass(Files.readAllBytes(Path.of(row.get("class_file").getAsString())), true, MethodHandles.Lookup.ClassOption.NESTMATE, MethodHandles.Lookup.ClassOption.STRONG);
            Method factoryDeclaration = Arrays.stream(hidden.lookupClass().getDeclaredMethods()).filter(method -> method.getName().equals("$capture")).findFirst().orElseThrow();
            MethodHandle factory = hidden.findStatic(hidden.lookupClass(), "$capture", MethodType.methodType(factoryDeclaration.getReturnType(), factoryDeclaration.getParameterTypes()));
            MethodHandle generated = hidden.findVirtual(hidden.lookupClass(), row.get("sam_name").getAsString(), MethodType.fromMethodDescriptorString(row.get("sam_descriptor").getAsString(), loader));
            MethodHandle original = lookup.findStatic(owner, row.get("implementation_name").getAsString(), MethodType.fromMethodDescriptorString(row.get("implementation_descriptor").getAsString(), loader));
            Class<?>[] argumentTypes = MethodType.fromMethodDescriptorString(row.get("instantiated_descriptor").getAsString(), loader).parameterArray();
            int cases = 0, successes = 0;
            for (int variant = 0; variant < row.get("capture_variants").getAsInt(); ++variant)
              for (JsonElement modeElement : row.getAsJsonArray("capture_modes")) {
                String mode = modeElement.getAsString();
                for (JsonElement caseElement : row.getAsJsonArray("argument_cases")) {
                    JsonArray modes = caseElement.getAsJsonArray();
                    Object[] actualCaptures = captures(factoryDeclaration.getParameterTypes(), cp, variant, mode);
                    Object[] expectedCaptures = captures(factoryDeclaration.getParameterTypes(), cp, variant, mode);
                    Object closure = factory.invokeWithArguments(actualCaptures);
                    if (factory.invokeWithArguments(actualCaptures) == closure) throw new AssertionError("Factory identity reused: CP" + cp);
                    for (int i = 0; i < actualCaptures.length; ++i) {
                        Field field = hidden.lookupClass().getDeclaredField("c" + i); field.setAccessible(true);
                        if (!Objects.equals(field.get(closure), actualCaptures[i])) throw new AssertionError("Capture changed: CP" + cp);
                    }
                    List<Object> actualArgs = new ArrayList<>(), expectedArgs = new ArrayList<>(Arrays.asList(expectedCaptures));
                    actualArgs.add(closure);
                    boolean badCast = false;
                    for (int i = 0; i < argumentTypes.length; ++i) {
                        String kind = modes.get(i).getAsString();
                        Object actual = kind.equals("null") ? null : kind.equals("wrong") ? new Object() : sample(argumentTypes[i], cp, i, kind.equals("alternate"), "value");
                        Object expected = kind.equals("null") ? null : kind.equals("wrong") ? new Object() : sample(argumentTypes[i], cp, i, kind.equals("alternate"), "value");
                        actualArgs.add(actual);
                        try { expectedArgs.add(argumentTypes[i].cast(expected)); }
                        catch (ClassCastException error) { badCast = true; }
                    }
                    Outcome actual = invoke(generated, actualArgs);
                    Outcome expected = badCast ? new Outcome(null, ClassCastException.class) : invoke(original, expectedArgs);
                    if (actual.failure != expected.failure || actual.failure == null && !Objects.equals(actual.value, expected.value))
                        throw new AssertionError("Original result/failure differs at CP" + cp + " " + mode + " " + modes + ": " + actual + " vs " + expected);
                    if (actual.failure == null) successes++;
                    cases++;
                }
              }
            if (cases != row.get("expected_cases").getAsInt() || successes == 0) throw new AssertionError("Insufficient cases: CP" + cp);
            JsonObject proof = new JsonObject(); proof.addProperty("CP", cp); proof.addProperty("cases", cases); proof.addProperty("successful_observations", successes); proof.addProperty("host_sha256", classHash(host)); proof.addProperty("owner_sha256", classHash(owner)); result.add(proof); total += cases;
        }
        JsonObject output = new JsonObject(); output.addProperty("verified", true); output.addProperty("cases", total); output.add("sites", result); output.addProperty("development_reference_only", true); output.addProperty("input_interface_peer_not_game_runtime", true);
        System.out.println(output);
    }
}
