import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteOrder;

/** Optional JVM development reference. This is not the delivered ASM runtime. */
public final class ByteArrayViewPlainGetReference {
    private static long get(VarHandle handle, byte[] bytes, int index, char kind) {
        return switch (kind) {
            case 'C' -> ((char) handle.get(bytes, index)) & 0xffffL;
            case 'S' -> ((short) handle.get(bytes, index)) & 0xffffL;
            case 'I' -> ((int) handle.get(bytes, index)) & 0xffffffffL;
            case 'J' -> (long) handle.get(bytes, index);
            case 'F' -> Float.floatToRawIntBits((float) handle.get(bytes, index)) & 0xffffffffL;
            case 'D' -> Double.doubleToRawLongBits((double) handle.get(bytes, index));
            default -> throw new AssertionError(kind);
        };
    }

    private static long bits(byte[] bytes, int index, int width, ByteOrder order) {
        long value = 0;
        for (int n = 0; n < width; n++) {
            int at = order == ByteOrder.BIG_ENDIAN ? index + n : index + width - n - 1;
            value = (value << 8) | (bytes[at] & 0xffL);
        }
        return value;
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    private static void rejected(VarHandle handle, byte[] bytes, int index, char kind, Class<?> expected) {
        try {
            get(handle, bytes, index, kind);
        } catch (Throwable error) {
            require(expected.isInstance(error), "wrong rejection: " + error);
            return;
        }
        throw new AssertionError("accepted invalid coordinate");
    }

    public static void main(String[] args) {
        char[] kinds = {'C', 'S', 'I', 'J', 'F', 'D'};
        Class<?>[] views = {char[].class, short[].class, int[].class, long[].class, float[].class, double[].class};
        int[] widths = {2, 2, 4, 8, 4, 8};
        int successful = 0;
        int rejected = 0;
        for (int family = 0; family < kinds.length; family++) {
            char kind = kinds[family];
            int width = widths[family];
            for (ByteOrder order : new ByteOrder[]{ByteOrder.BIG_ENDIAN, ByteOrder.LITTLE_ENDIAN}) {
                VarHandle handle = MethodHandles.byteArrayViewVarHandle(views[family], order);
                byte[] bytes = new byte[2 * width + 3];
                for (int n = 0; n < bytes.length; n++) bytes[n] = (byte) (0x13 + n * 37);
                for (int index : new int[]{0, 1, bytes.length - width}) {
                    long expected = bits(bytes, index, width, order);
                    long actual = get(handle, bytes, index, kind);
                    require(actual == expected, "plain value differs: " + kind + "/" + order + "/" + index);
                    System.out.printf("value %c %s index=%d bits=%016x%n", kind, order, index, actual);
                    successful++;
                }
                rejected(handle, bytes, -1, kind, IndexOutOfBoundsException.class);
                rejected(handle, bytes, bytes.length - width + 1, kind, IndexOutOfBoundsException.class);
                rejected(handle, new byte[width - 1], 0, kind, IndexOutOfBoundsException.class);
                rejected(handle, null, 0, kind, NullPointerException.class);
                rejected += 4;
                if (kind == 'F' || kind == 'D') {
                    long[] values = kind == 'F'
                        ? new long[]{0x80000000L, 0x3fa00000L, 0x7fc12345L}
                        : new long[]{0x8000000000000000L, 0x3ff4000000000000L, 0x7ff8123456789abcL};
                    for (long value : values) {
                        for (int n = 0; n < width; n++) {
                            int shift = 8 * (order == ByteOrder.BIG_ENDIAN ? width - n - 1 : n);
                            bytes[1 + n] = (byte) (value >>> shift);
                        }
                        require(get(handle, bytes, 1, kind) == value, "raw FP bits differ");
                        successful++;
                    }
                }
            }
        }
        require(successful == 48 && rejected == 48, "case inventory changed");
        System.out.printf("REFERENCE_ONLY successful=%d rejected=%d; no ASM or game execution%n", successful, rejected);
    }
}
