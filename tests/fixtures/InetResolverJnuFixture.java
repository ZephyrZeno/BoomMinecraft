import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;

// Isolated development reference only. Never linked into a game image.
public final class InetResolverJnuFixture {
    private static native byte[] encode(String value, String encoding);
    private static native String jniString(byte[] bytes);
    private static native void errorMessage(int status, byte[] hostname) throws java.net.UnknownHostException;

    private static String units(String hex) {
        char[] value = new char[hex.length() / 4];
        for (int i = 0; i < value.length; i++) {
            value[i] = (char) Integer.parseInt(hex.substring(i * 4, i * 4 + 4), 16);
        }
        return new String(value);
    }

    private static String hexUnits(String value) {
        if (value == null) return "null";
        StringBuilder result = new StringBuilder();
        for (int i = 0; i < value.length(); i++) {
            result.append(String.format("%04x", (int) value.charAt(i)));
        }
        return result.toString();
    }

    public static void main(String[] args) throws Exception {
        System.load(Path.of(args[0]).toAbsolutePath().toString());
        for (String line : Files.readAllLines(Path.of(args[1]))) {
            String[] row = line.split("\t", -1);
            try {
                if (row[1].equals("encode")) {
                    byte[] value = encode(units(row[3]), row[2]);
                    if (value == null) throw new AssertionError("null without exception");
                    System.out.println(row[0] + "\tbytes\t" + HexFormat.of().formatHex(value));
                } else if (row[1].equals("jni")) {
                    System.out.println(row[0] + "\tstring\t" + hexUnits(jniString(HexFormat.of().parseHex(row[3]))));
                } else if (row[1].equals("error")) {
                    errorMessage(Integer.parseUnsignedInt(row[2]), HexFormat.of().parseHex(row[3]));
                    throw new AssertionError("missing UnknownHostException");
                } else {
                    throw new AssertionError("unknown case");
                }
            } catch (IllegalArgumentException | java.net.UnknownHostException | OutOfMemoryError failure) {
                System.out.println(row[0] + "\tthrow\t" + failure.getClass().getName().replace('.', '/')
                        + "\t" + hexUnits(failure.getMessage()));
            }
        }
    }
}
