package boom.reference;

import java.io.InputStream;
import java.lang.invoke.MethodHandles;
import java.lang.reflect.Array;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;

/** Development JDK contract oracle; never used by the assembly game runtime. */
public final class ClassLoaderFindLoadedReference {
    public static final class Payload {}
    public static final class FailsInitialization {
        static {
            if (fail()) throw new IllegalStateException("fixture initializer");
        }
        private static boolean fail() { return true; }
    }

    private static final String RESOURCE_PREFIX = "ClassLoaderFindLoadedReference$";
    private static final String PREFIX = ClassLoaderFindLoadedReference.class.getName() + "$";
    private static final String PAYLOAD = PREFIX + "Payload";
    private static final String FAILS = PREFIX + "FailsInitialization";
    private static final List<String> results = new ArrayList<>();
    private static Method nativeFind;
    private static Method wrapperFind;

    private static byte[] resource(String suffix) throws Exception {
        try (InputStream in = ClassLoaderFindLoadedReference.class.getResourceAsStream(RESOURCE_PREFIX + suffix + ".class")) {
            if (in == null) throw new AssertionError("Missing self-authored fixture bytes");
            return in.readAllBytes();
        }
    }

    private static final class Definer extends ClassLoader {
        private final byte[] payload;
        private final byte[] fails;
        Definer(byte[] payload, byte[] fails) {
            super(null);
            this.payload = payload;
            this.fails = fails;
        }
        Class<?> definePayload() { return defineClass(PAYLOAD, payload, 0, payload.length); }
        @Override protected Class<?> findClass(String name) throws ClassNotFoundException {
            byte[] bytes;
            if (name.equals(PAYLOAD)) bytes = payload;
            else if (name.equals(FAILS)) bytes = fails;
            else throw new ClassNotFoundException(name);
            return defineClass(name, bytes, 0, bytes.length);
        }
    }

    private static Class<?> query(Method method, ClassLoader loader, String name) throws Exception {
        try {
            return (Class<?>) method.invoke(loader, name);
        } catch (InvocationTargetException wrapped) {
            Throwable cause = wrapped.getCause();
            if (cause instanceof Exception ex) throw ex;
            if (cause instanceof Error error) throw error;
            throw new AssertionError(cause);
        }
    }

    private static Class<?> find(ClassLoader loader, String name) throws Exception {
        return query(nativeFind, loader, name);
    }

    private static void check(String id, boolean condition) {
        if (!condition) throw new AssertionError(id);
        results.add(id);
    }

    public static void main(String[] args) throws Exception {
        nativeFind = ClassLoader.class.getDeclaredMethod("findLoadedClass0", String.class);
        wrapperFind = ClassLoader.class.getDeclaredMethod("findLoadedClass", String.class);
        nativeFind.setAccessible(true);
        wrapperFind.setAccessible(true);
        byte[] payload = resource("Payload");
        byte[] fails = resource("FailsInitialization");
        Definer first = new Definer(payload, fails);
        Definer second = new Definer(payload, fails);
        ClassLoader child = new ClassLoader(first) {};
        ClassLoader untouchedSibling = new ClassLoader(first) {};

        check("native_null_name", find(first, null) == null);
        check("wrapper_null_name", query(wrapperFind, first, null) == null);
        check("native_empty_name", find(first, "") == null);
        check("never_defined_name", find(first, PAYLOAD) == null);
        check("uninitiated_bootstrap_String", find(first, "java.lang.String") == null);
        Class<?> a = first.definePayload();
        check("defined_before_initializer", find(first, PAYLOAD) == a);
        check("native_slash_name", find(first, PAYLOAD.replace('.', '/')) == a);
        check("Java_wrapper_filters_slash", query(wrapperFind, first, PAYLOAD.replace('.', '/')) == null);
        check("other_definer_still_empty", find(second, PAYLOAD) == null);
        check("parent_definition_not_child_initiation", find(child, PAYLOAD) == null);
        Class<?> b = second.definePayload();
        check("same_name_distinct_definers", a != b && find(second, PAYLOAD) == b && find(first, PAYLOAD) == a);
        boolean duplicateRejected = false;
        try { first.definePayload(); } catch (LinkageError expected) { duplicateRejected = true; }
        check("conflict_does_not_replace_original", duplicateRejected && find(first, PAYLOAD) == a);

        Class<?> delegated = Class.forName(PAYLOAD, false, child);
        check("delegation_retains_parent_identity", delegated == a && delegated.getClassLoader() == first);
        check("VM_initiation_publishes_child_mapping", find(child, PAYLOAD) == a);
        check("uninitiated_sibling_stays_empty", find(untouchedSibling, PAYLOAD) == null);

        Class<?> coldFailure = Class.forName(FAILS, false, first);
        check("cold_class_is_already_loaded", find(first, FAILS) == coldFailure);
        boolean initializerFailed = false;
        try { Class.forName(FAILS, true, first); }
        catch (ExceptionInInitializerError expected) { initializerFailed = true; }
        check("initializer_failure_observed", initializerFailed);
        check("failed_initializer_retains_loaded_Class", find(first, FAILS) == coldFailure);

        String array1 = "[L" + PAYLOAD + ";";
        String array3 = "[[[L" + PAYLOAD + ";";
        check("native_absent_array_dimension", find(first, array3) == null);
        Class<?> oneDimensional = Array.newInstance(a, 0).getClass();
        check("native_existing_array", find(first, array1) == oneDimensional);
        check("Java_wrapper_filters_array", query(wrapperFind, first, array1) == null);
        check("array_needs_initiated_element", find(untouchedSibling, array1) == null);
        check("array_visible_through_initiated_child", find(child, array1) == oneDimensional);
        check("array_miss_did_not_create_Class", find(first, array3) == null);
        Class<?> threeDimensional = Array.newInstance(a, 0, 0, 0).getClass();
        check("native_does_not_create_missing_array", find(first, array3) == threeDimensional);
        check("primitive_array_VM_identity", find(untouchedSibling, "[I") == int[].class);

        Class<?> hidden = MethodHandles.lookup().defineHiddenClass(payload, false).lookupClass();
        check("hidden_Class_created", hidden.isHidden());
        check("hidden_name_not_in_named_dictionary", find(hidden.getClassLoader(), hidden.getName()) == null);
        check("oversized_modified_UTF8_symbol", find(first, "A".repeat(65536)) == null);
        check("embedded_NUL_does_not_alias", find(first, PAYLOAD + '\0') == null);

        StringBuilder out = new StringBuilder("{\"scope\":\"development_JDK21_native_contract_only\",\"CDS\":\"off\",\"passed\":");
        out.append(results.size()).append(",\"cases\":[");
        for (int i = 0; i < results.size(); i++) {
            if (i != 0) out.append(',');
            out.append('"').append(results.get(i)).append('"');
        }
        out.append("],\"assembly_executed\":false,\"game_started\":false}");
        System.out.println(out);
    }
}
