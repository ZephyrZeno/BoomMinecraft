import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.nio.charset.Charset;

/** Development reference only; never linked into the ASM game runtime. */
public final class InetLocalHostnameFixture {
    private static String units(String value) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < value.length(); i++) {
            out.append(String.format("%04x", (int) value.charAt(i)));
        }
        return out.toString();
    }

    public static void main(String[] args) throws Exception {
        InetAddress.getLoopbackAddress(); // Initialize libnet without DNS lookup.
        String prior = null;
        for (int family : new int[]{4, 6}) {
            Class<?> type = Class.forName("java.net.Inet" + family + "AddressImpl");
            Constructor<?> constructor = type.getDeclaredConstructor();
            constructor.setAccessible(true);
            Method method = type.getDeclaredMethod("getLocalHostName");
            method.setAccessible(true);
            String name = (String) method.invoke(constructor.newInstance());
            if (name == null || (prior != null && !prior.equals(name))) {
                throw new AssertionError("Original family hostname mismatch");
            }
            prior = name;
            System.out.println("native." + family + "=" + units(name));
        }
        System.out.println("jnu.encoding=" + units(System.getProperty("sun.jnu.encoding")));
        String[] encodings = {"UTF-8", "8859_1", "ISO8859-1", "ISO8859_1",
                              "ISO646-US", "Cp1252", "utf-16le", "GBK"};
        byte[][] samples = {new byte[]{65, 90}, new byte[]{(byte) 0xc3, (byte) 0xa9},
                            new byte[]{(byte) 0x80, (byte) 0x81, (byte) 0xff},
                            new byte[]{(byte) 0xf0, (byte) 0x9f, (byte) 0x98, (byte) 0x80}};
        for (String encoding : encodings) {
            // This one alias is the original JNU policy, not UTF16 decoding.
            Charset charset = Charset.forName(encoding.equals("utf-16le") ? "Cp1252" : encoding);
            for (int index = 0; index < samples.length; index++) {
                System.out.println("decode." + encoding + "." + index + "="
                    + units(new String(samples[index], charset)));
            }
        }
    }
}
