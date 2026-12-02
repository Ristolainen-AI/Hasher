// Project-written generator of reference-lengths.tsv and
// reference-lengths-seed-9747b28c.tsv: MurmurHash3 x64_128 of every prefix
// length 0..=4160 of the input byte i = (i % 251), computed with Apache
// Commons Codec (org.apache.commons.codec.digest.MurmurHash3.hash128x64,
// Apache-2.0), an implementation independent of this project. Not part of
// any build. hash128x64 is the corrected method; the deprecated hash128
// overloads sign-extend the seed and are not used.
//
//   javac -cp commons-codec-1.17.1.jar -d out Murmur3X64_128Reference.java
//   java -cp commons-codec-1.17.1.jar:out Murmur3X64_128Reference 0
//   java -cp commons-codec-1.17.1.jar:out Murmur3X64_128Reference 9747b28c
//   java -cp commons-codec-1.17.1.jar:out Murmur3X64_128Reference check
//   java -cp commons-codec-1.17.1.jar:out Murmur3X64_128Reference pattern <seed> <length>
//   java -cp commons-codec-1.17.1.jar:out Murmur3X64_128Reference a <seed> <length>
//
// Seeds are in hex. With a seed alone, each line is the length, a tab and
// the digest as Hasher writes it: h1 then h2 (the two longs hash128x64
// returns, in that order), each as its 8 bytes little-endian, the bytes the
// reference stores in its output buffer on a little-endian machine.
// `check` prints SMHasher's verification value and published values;
// `pattern` and `a` print one digest of the pattern input or of repeated
// 'a' bytes.
import java.nio.charset.StandardCharsets;
import org.apache.commons.codec.digest.MurmurHash3;

public class Murmur3X64_128Reference {
    static byte[] bytes(long[] h) {
        byte[] out = new byte[16];
        for (int lane = 0; lane < 2; lane++) {
            for (int b = 0; b < 8; b++) {
                out[lane * 8 + b] = (byte) (h[lane] >>> (8 * b));
            }
        }
        return out;
    }

    static String hex(long[] h) {
        StringBuilder text = new StringBuilder();
        for (byte b : bytes(h)) {
            text.append(String.format("%02x", b & 0xff));
        }
        return text.toString();
    }

    static long[] hash(byte[] data, int length, int seed) {
        return MurmurHash3.hash128x64(data, 0, length, seed);
    }

    static byte[] pattern(int length) {
        byte[] input = new byte[length];
        for (int i = 0; i < length; i++) {
            input[i] = (byte) (i % 251);
        }
        return input;
    }

    static int seed(String hex) {
        return (int) Long.parseLong(hex, 16);
    }

    // SMHasher's VerificationTest: keys {}, {0}, ..., {0..254} with seed
    // 256 - length, 16-byte outputs concatenated, hashed with seed 0, first
    // four output bytes read little-endian.
    static int verification() {
        byte[] key = new byte[256];
        byte[] hashes = new byte[256 * 16];
        for (int i = 0; i < 256; i++) {
            key[i] = (byte) i;
            System.arraycopy(bytes(hash(key, i, 256 - i)), 0, hashes, i * 16, 16);
        }
        return (int) hash(hashes, hashes.length, 0)[0];
    }

    static void named(String text) {
        byte[] data = text.getBytes(StandardCharsets.UTF_8);
        long[] h = hash(data, data.length, 0);
        System.out.printf("seed 0 %-46s (%d, %d) %s%n", "\"" + text + "\"", h[0], h[1], hex(h));
    }

    public static void main(String[] args) {
        if (args[0].equals("check")) {
            System.out.printf("verification 0x%08X%n", verification());
            for (String text : new String[] {"", "hello",
                    "The quick brown fox jumps over the lazy dog"}) {
                named(text);
            }
            return;
        }
        if (args[0].equals("pattern") || args[0].equals("a")) {
            int length = Integer.parseInt(args[2]);
            byte[] input = pattern(length);
            if (args[0].equals("a")) {
                java.util.Arrays.fill(input, (byte) 'a');
            }
            System.out.println(hex(hash(input, length, seed(args[1]))));
            return;
        }
        int seed = seed(args[0]);
        byte[] input = pattern(4160);
        for (int len = 0; len <= input.length; len++) {
            System.out.printf("%d\t%s%n", len, hex(hash(input, len, seed)));
        }
    }
}
