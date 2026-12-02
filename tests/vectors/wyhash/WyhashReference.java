// Project-written generator of the hash4j column of hash4j-lengths.tsv:
// wyhash of every prefix length 0..=4160 of the input byte i = (i % 251),
// with seeds 0 and 0x0123456789abcdef, computed with hash4j's WyhashFinal4
// (Dynatrace, Apache-2.0), an implementation independent of this project,
// constructed through reflection with the default secret of wyhash final
// version 4.2/4.3 instead of hash4j's built-in version 4.0 secret. Not part
// of any build.
//
// hash4j implements final version 4.0, whose three-lane loop runs while MORE
// than 48 bytes remain (`i > 48`); version 4.1 changed that to `i >= 48`, and
// 4.2 changed only the default secret. So with the 4.2 secret its result
// equals wyhash 4.2 at every length except the positive multiples of 48,
// where the two loops split the input differently. This driver prints every
// length; the multiples of 48 are marked `v4.0` and are NOT wyhash 4.2.
//
//   CP=intellij.libraries.hash4j.jar
//   javac -cp $CP -d out WyhashReference.java
//   java -cp $CP:out WyhashReference
//   java -cp $CP:out WyhashReference named
//
// Each line is the seed in hex, the length, the 64-bit result as 16 hex
// digits big-endian (as Hasher prints it), and `4.2` or `v4.0`. With `named`
// it prints the named inputs of cases.tsv the same way, with a name instead
// of the length.
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.util.Arrays;

public class WyhashReference {
    static final long[] SECRET_4_2 = {
        0x2d358dccaa6c78a5L, 0x8bb84b93962eacc9L, 0x4b33a62ed433d4a3L, 0x4d5a2da51de1aa47L
    };

    static byte[] pattern(int len) {
        byte[] input = new byte[len];
        for (int i = 0; i < len; i++) {
            input[i] = (byte) (i % 251);
        }
        return input;
    }

    static void named(Constructor<?> ctor, Method hash, String name, long seed, byte[] input)
            throws Exception {
        Object hasher = ctor.newInstance(seed, SECRET_4_2.clone());
        long h = (long) hash.invoke(hasher, (Object) input);
        String version = (input.length > 0 && input.length % 48 == 0) ? "v4.0" : "4.2";
        System.out.printf("%016x\t%s\t%016x\t%s%n", seed, name, h, version);
    }

    public static void main(String[] args) throws Exception {
        Class<?> c = Class.forName("com.dynatrace.hash4j.hashing.WyhashFinal4");
        Constructor<?> ctor = c.getDeclaredConstructor(long.class, long[].class);
        ctor.setAccessible(true);
        Method hash = Class.forName("com.dynatrace.hash4j.hashing.Hasher64")
                .getMethod("hashBytesToLong", byte[].class);
        if (args.length == 1 && args[0].equals("named")) {
            String[] msgs = {"", "a", "abc", "message digest", "abcdefghijklmnopqrstuvwxyz",
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890"};
            for (int i = 0; i < msgs.length; i++) {
                named(ctor, hash, "test_vector-" + i, i, msgs[i].getBytes("UTF-8"));
            }
            for (String m : new String[] {"hello", "123456789", "The quick brown fox jumps over the lazy dog"}) {
                named(ctor, hash, m, 0, m.getBytes("UTF-8"));
            }
            for (int n : new int[] {16, 17, 32, 47, 48, 49, 64, 95, 96, 97, 144, 65600, 3000001, 4194319}) {
                named(ctor, hash, "pattern-" + n, 0, pattern(n));
            }
            byte[] a = new byte[1000000];
            Arrays.fill(a, (byte) 'a');
            named(ctor, hash, "million-a", 0, a);
            named(ctor, hash, "pattern-1000", 0x0123456789abcdefL, pattern(1000));
            named(ctor, hash, "pattern-100", -1L, pattern(100));
            return;
        }
        byte[] input = new byte[4160];
        for (int i = 0; i < input.length; i++) {
            input[i] = (byte) (i % 251);
        }
        for (long seed : new long[] {0L, 0x0123456789abcdefL}) {
            Object hasher = ctor.newInstance(seed, SECRET_4_2.clone());
            for (int len = 0; len <= input.length; len++) {
                long h = (long) hash.invoke(hasher, (Object) Arrays.copyOf(input, len));
                String version = (len > 0 && len % 48 == 0) ? "v4.0" : "4.2";
                System.out.printf("%016x\t%d\t%016x\t%s%n", seed, len, h, version);
            }
        }
    }
}
