import com.mojang.serialization.Codec;
import java.lang.invoke.CallSite;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.lang.runtime.ObjectMethods;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Objects;

/** Locked development JDK reference; never loaded by the delivery runtime. */
public final class RecordObjectMethodsOracle {
    private static String log = "";
    private static int cases;
    private record Outcome(Object value, Class<?> error, String calls) {}
    private record AccessorOverride(Object first, Object second) {
        public Object first() { throw new AssertionError("Accessor must not be called"); }
    }
    private static final class Token implements InvocationHandler {
        final String key;
        final int hash;
        final String text;
        final String failure;
        Token(String key, int hash, String text, String failure) {
            this.key = key; this.hash = hash; this.text = text; this.failure = failure;
        }
        public Object invoke(Object self, Method method, Object[] args) {
            String name = method.getName();
            log += name + ":" + key + ";";
            if (name.equals(failure)) throw new IllegalStateException(key);
            return switch (name) {
                case "toString" -> text;
                case "hashCode" -> hash;
                case "equals" -> args[0] != null && Proxy.isProxyClass(args[0].getClass())
                        && Proxy.getInvocationHandler(args[0]) instanceof Token other && key.equals(other.key);
                default -> throw new AssertionError("Unexpected Codec method: " + name);
            };
        }
    }
    private static Codec<?> token(String key, int hash, String text, String failure) {
        return (Codec<?>) Proxy.newProxyInstance(Codec.class.getClassLoader(), new Class<?>[]{Codec.class},
                new Token(key, hash, text, failure));
    }
    private interface Task { Object run() throws Throwable; }
    private static Outcome outcome(Task task) {
        log = "";
        try { return new Outcome(task.run(), null, log); }
        catch (Throwable error) {
            if (error instanceof InvocationTargetException wrapped) error = wrapped.getCause();
            return new Outcome(null, error.getClass(), log);
        }
    }
    private static void same(Task actual, Task expected) {
        Outcome right = outcome(expected), left = outcome(actual);
        if (left.error != right.error || !Objects.equals(left.value, right.value)
                || !left.calls.equals(right.calls)) throw new AssertionError("Record result, failure or call order differs");
        cases++;
    }
    private static void check(boolean condition) {
        if (!condition) throw new AssertionError("Record bootstrap contract differs");
        cases++;
    }
    private static void source(Class<?> type, String expected) throws Exception {
        byte[] bytes;
        try (var input = type.getResourceAsStream("/" + type.getName().replace('.', '/') + ".class")) {
            bytes = input.readAllBytes();
        }
        check(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)).equals(expected));
    }
    public static void main(String[] args) throws Throwable {
        Class<?> type = Class.forName("com.mojang.serialization.codecs.EitherCodec");
        source(ObjectMethods.class, args[0]); source(type, args[1]);
        source(String.class, args[2]); source(Objects.class, args[3]);
        Constructor<?> constructor = type.getConstructor(Codec.class, Codec.class);
        Method text = type.getMethod("toString"), hash = type.getMethod("hashCode"), equal = type.getMethod("equals", Object.class);
        Codec<?> a = token("a", Integer.MAX_VALUE, "a", null), b = token("b", Integer.MIN_VALUE, "b", null);
        Codec<?> aa = token("a", Integer.MAX_VALUE, "a", null), bb = token("b", Integer.MIN_VALUE, "b", null);
        Codec<?> wide = token("wide", -1, "\u4e2d\u6587\ud800", null), nil = token("nil", 0, null, null);
        Object[][] vectors = {{null,null,null,null},{a,b,aa,bb},{a,b,bb,aa},{a,null,aa,null},{null,b,null,bb},
                {wide,nil,wide,nil},{Codec.STRING,null,Codec.STRING,null},{nil,wide,a,b}};
        for (Object[] values : vectors) {
            Object first = values[0], second = values[1], otherFirst = values[2], otherSecond = values[3];
            Object left = constructor.newInstance(first,second), right = constructor.newInstance(otherFirst,otherSecond);
            same(() -> text.invoke(left), () -> "EitherCodec[first=" + String.valueOf(first) + ", second=" + String.valueOf(second) + "]");
            same(() -> hash.invoke(left), () -> Objects.hashCode(first) * 31 + Objects.hashCode(second));
            same(() -> equal.invoke(left,right), () -> Objects.equals(second,otherSecond) && Objects.equals(first,otherFirst));
            same(() -> equal.invoke(left,left), () -> true);
            same(() -> equal.invoke(left,new Object[]{null}), () -> false);
            same(() -> equal.invoke(left,new Object()), () -> false);
        }
        for (String operation : new String[]{"toString","hashCode","equals"}) {
            Codec<?> fail = token("fail", 123, "fail", operation), other = token("fail", 123, "fail", null);
            for (boolean last : new boolean[]{false,true}) {
                Object first = last ? a : fail, second = last ? fail : b;
                Object otherFirst = last ? aa : other, otherSecond = last ? other : bb;
                Object left = constructor.newInstance(first,second), right = constructor.newInstance(otherFirst,otherSecond);
                if (operation.equals("toString")) same(() -> text.invoke(left), () -> "EitherCodec[first=" + String.valueOf(first) + ", second=" + String.valueOf(second) + "]");
                if (operation.equals("hashCode")) same(() -> hash.invoke(left), () -> Objects.hashCode(first)*31+Objects.hashCode(second));
                if (operation.equals("equals")) same(() -> equal.invoke(left,right), () -> Objects.equals(second,otherSecond)&&Objects.equals(first,otherFirst));
            }
        }
        MethodHandles.Lookup lookup = MethodHandles.privateLookupIn(type,MethodHandles.lookup());
        MethodHandle first = lookup.findGetter(type,"first",Codec.class), second = lookup.findGetter(type,"second",Codec.class);
        MethodHandle eq = ((CallSite)ObjectMethods.bootstrap(lookup,"equals",MethodType.methodType(boolean.class,type,Object.class),type,"ignored",first,second)).dynamicInvoker();
        MethodHandle hc = ((CallSite)ObjectMethods.bootstrap(lookup,"hashCode",MethodType.methodType(int.class,type),type,"ignored",first,second)).dynamicInvoker();
        MethodHandle ts = ((CallSite)ObjectMethods.bootstrap(lookup,"toString",MethodType.methodType(String.class,type),type,"left;right",first,second)).dynamicInvoker();
        Object sample = constructor.newInstance(a,b);
        same(() -> ts.invokeWithArguments(sample), () -> "EitherCodec[left=" + String.valueOf(a) + ", right=" + String.valueOf(b) + "]");
        same(() -> hc.invokeWithArguments(sample), () -> Objects.hashCode(a)*31+Objects.hashCode(b));
        same(() -> eq.invokeWithArguments(sample,sample), () -> true);
        same(() -> eq.invokeWithArguments(new Object[]{null,null}), () -> true);
        same(() -> eq.invokeWithArguments(null,new Object()), () -> false);
        same(() -> eq.invokeWithArguments(null,sample), () -> { throw new NullPointerException(); });
        MethodHandle normalText = ((CallSite)ObjectMethods.bootstrap(lookup,"toString",MethodType.methodType(String.class,type),type,"first;second",first,second)).dynamicInvoker();
        same(() -> normalText.invokeWithArguments(new Object[]{null}), () -> { throw new NullPointerException(); });
        same(() -> hc.invokeWithArguments(new Object[]{null}), () -> { throw new NullPointerException(); });
        same(() -> new AccessorOverride("field","value").toString(), () -> "AccessorOverride[first=field, second=value]");
        System.out.println("{\"verified\":true,\"cases\":" + cases + ",\"source_class_digests_checked\":4}");
    }
}
