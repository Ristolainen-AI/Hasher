// Project-written driver for the hash4j column of the rapidhash V3 reference
// sets: rapidhash_withSeed of every prefix length 0..=4160 of the input byte
// i = (i % 251), with seeds 0 and 0x0123456789abcdef, computed with hash4j's
// Hashing.rapidhashV3(seed) (Dynatrace, Apache-2.0), an implementation
// independent of this project. hash4j documents it as compatible with
// rapidhash_withSeed of rapidhash.h revision bc4b4baa (the re-released V3,
// not the first V3 release, which differs at input lengths 5, 6 and 7). Not
// part of any build.
//
//   CP=intellij.libraries.hash4j.jar
//   javac -cp $CP -d out RapidhashV3Reference.java
//   java -cp $CP:out RapidhashV3Reference
//   java -cp $CP:out RapidhashV3Reference smhasher
//   java -cp $CP:out RapidhashV3Reference named
//
// Each line is the seed in hex, the length, and the 64-bit result as 16 hex
// digits big-endian (as Hasher prints it). With `named` it prints the named
// inputs of cases.tsv the same way, with a name instead of the length.
import com.dynatrace.hash4j.hashing.Hasher64;
import com.dynatrace.hash4j.hashing.Hashing;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public class RapidhashV3Reference {
    static byte[] pattern(int len) {
        byte[] input = new byte[len];
        for (int i = 0; i < len; i++) {
            input[i] = (byte) (i % 251);
        }
        return input;
    }

    static long hash(long seed, byte[] input) {
        return Hashing.rapidhashV3(seed).hashBytesToLong(input);
    }

    static void named(String kind, long seed, String name, byte[] input) {
        System.out.printf("%s\t%s\t%s\t%016x%n", kind, Long.toUnsignedString(seed), name, hash(seed, input));
    }

    public static void main(String[] args) {
        if (args.length == 1 && args[0].equals("smhasher")) {
            byte[] key = new byte[256];
            byte[] hashes = new byte[256 * 8];
            for (int len = 0; len < 256; len++) {
                key[len] = (byte) len;
                long h = hash(256 - len, Arrays.copyOf(key, len));
                for (int j = 0; j < 8; j++) {
                    hashes[len * 8 + j] = (byte) (h >>> (8 * j));
                }
            }
            System.out.printf("%08X%n", (int) hash(0, hashes));
            return;
        }
        if (args.length == 1 && args[0].equals("named")) {
            for (String m : new String[] {"", "a", "abc", "hello", "123456789",
                    "The quick brown fox jumps over the lazy dog"}) {
                named("text", 0, m, m.getBytes(StandardCharsets.UTF_8));
            }
            for (long seed : new long[] {42L, -1L}) {
                named("text", seed, "abc", "abc".getBytes(StandardCharsets.UTF_8));
            }
            for (int n : new int[] {5, 6, 7, 16, 17, 112, 113, 224, 225, 65600, 3000001, 4194319}) {
                named("pattern", 0, Integer.toString(n), pattern(n));
            }
            byte[] a = new byte[1000000];
            Arrays.fill(a, (byte) 'a');
            named("million-a", 0, "1000000", a);
            named("pattern", 0x0123456789abcdefL, "1000", pattern(1000));
            named("pattern", -1L, "100", pattern(100));
            return;
        }
        byte[] input = pattern(4160);
        for (long seed : new long[] {0L, 0x0123456789abcdefL}) {
            for (int len = 0; len <= input.length; len++) {
                System.out.printf("%016x\t%d\t%016x%n", seed, len, hash(seed, Arrays.copyOf(input, len)));
            }
        }
    }
}
