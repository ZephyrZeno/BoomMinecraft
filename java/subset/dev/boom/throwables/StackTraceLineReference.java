package dev.boom.throwables;

import java.lang.reflect.InvocationTargetException;
import java.nio.file.Files;
import java.nio.file.Path;

/** Development oracle for generated Classfiles with duplicate/unsorted LNTs. */
public final class StackTraceLineReference {
    private static final class Loader extends ClassLoader {
        Class<?> define(byte[] bytes) {
            return defineClass(null, bytes, 0, bytes.length);
        }
    }

    public static void main(String[] args) throws Exception {
        for (int index = 0; index < args.length; index += 2) {
            Class<?> type = new Loader().define(Files.readAllBytes(Path.of(args[index])));
            int expected = Integer.parseInt(args[index + 1]);
            try {
                type.getMethod("run").invoke(null);
                throw new AssertionError("Generated method did not throw");
            } catch (InvocationTargetException failure) {
                StackTraceElement frame = failure.getCause().getStackTrace()[0];
                if (!frame.getClassName().equals(type.getName()) ||
                        !frame.getMethodName().equals("run") ||
                        frame.getLineNumber() != expected) {
                    throw new AssertionError("Unexpected original JVM frame: " + frame);
                }
                System.out.println(type.getName() + ":" + frame.getLineNumber());
            }
        }
    }
}
