// Project-written generator of reference-lengths.tsv and
// reference-lengths-seed-9747b28c.tsv: MurmurHash3 x86_32 of every prefix
// length 0..=4160 of the input byte i = (i % 251), computed with Apache
// Commons Codec (org.apache.commons.codec.digest.MurmurHash3.hash32x86,
// Apache-2.0), an implementation independent of this project. Not part of
// any build. hash32x86 is the corrected method; the deprecated hash32
// overloads sign-extend tail bytes of 0x80 and above and are not used.
//
//   javac -cp commons-codec-1.17.1.jar -d out Murmur3X86_32Reference.java
//   java -cp commons-codec-1.17.1.jar:out Murmur3X86_32Reference 0
//   java -cp commons-codec-1.17.1.jar:out Murmur3X86_32Reference 9747b28c
//   java -cp commons-codec-1.17.1.jar:out Murmur3X86_32Reference check
//   java -cp commons-codec-1.17.1.jar:out Murmur3X86_32Reference pattern <seed> <length>
//   java -cp commons-codec-1.17.1.jar:out Murmur3X86_32Reference a <seed> <length>
//
// Seeds are in hex. With a seed alone, each line is the length, a tab and
// the digest as Hasher writes it: the 32-bit result's bytes little-endian
// (the bytes the reference stores with *(uint32_t*)out = h1 on a
// little-endian machine), so the hex is the byte reverse of the integer.
// `check` prints SMHasher's verification value and published values;
// `pattern` and `a` print one digest of the pattern input or of repeated
// 'a' bytes.
import java.nio.charset.StandardCharsets;
import org.apache.commons.codec.digest.MurmurHash3;

public class Murmur3X86_32Reference {
    static String hex(int h) {
        return String.format("%02x%02x%02x%02x",
            h & 0xff, (h >>> 8) & 0xff, (h >>> 16) & 0xff, h >>> 24);
    }

    static int hash(byte[] data, int length, int seed) {
        return MurmurHash3.hash32x86(data, 0, length, seed);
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
    // 256 - length, outputs concatenated, hashed with seed 0, first four
    // output bytes read little-endian.
    static int verification() {
        byte[] key = new byte[256];
        byte[] hashes = new byte[256 * 4];
        for (int i = 0; i < 256; i++) {
            key[i] = (byte) i;
            int h = hash(key, i, 256 - i);
            for (int b = 0; b < 4; b++) {
                hashes[i * 4 + b] = (byte) (h >>> (8 * b));
            }
        }
        return hash(hashes, hashes.length, 0);
    }

    static void named(int seed, String text) {
        byte[] data = text.getBytes(StandardCharsets.UTF_8);
        int h = hash(data, data.length, seed);
        System.out.printf("seed %08x %-46s 0x%08x %s%n", seed, "\"" + text + "\"", h, hex(h));
    }

    public static void main(String[] args) {
        if (args[0].equals("check")) {
            System.out.printf("verification 0x%08X%n", verification());
            named(0, "");
            named(1, "");
            named(0xffffffff, "");
            int zeros = hash(new byte[4], 4, 0);
            System.out.printf("seed 00000000 %-46s 0x%08x %s%n", "{0, 0, 0, 0}", zeros, hex(zeros));
            for (String text : new String[] {"hello", "foo", "abc", "123456789"}) {
                named(0, text);
            }
            for (String text : new String[] {"aaaa", "Hello, world!",
                    "The quick brown fox jumps over the lazy dog"}) {
                named(0x9747b28c, text);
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
