// Project-written generator of reference-lengths.tsv: FarmHash Fingerprint64
// of every prefix length 0..=4160 of the input byte i = (i % 251), computed
// with two implementations independent of this project and of each other:
// Guava's Hashing.farmHashFingerprint64() (Apache-2.0) and hash4j's
// Hashing.farmHashNa() (Dynatrace, Apache-2.0). A line is printed only when
// both agree; any disagreement stops the program with exit status 1. Not part
// of any build.
//
//   CP=guava-33.4.6-jre.jar:intellij.libraries.hash4j.jar
//   javac -cp $CP -d out FarmHashFingerprint64Reference.java
//   java -cp $CP:out FarmHashFingerprint64Reference              # reference-lengths.tsv
//   java -cp $CP:out FarmHashFingerprint64Reference farmhash-test.tsv
//   java -cp $CP:out FarmHashFingerprint64Reference named            # cases.tsv values
//
// With a file argument it instead checks every row of farmhash-test.tsv (the
// upstream self-test table) against both implementations, regenerating the
// self-test's 1 MiB buffer, and prints the number of rows checked. With
// `named` it prints the named inputs of cases.tsv, a tab, their result in hex
// and as BigQuery's signed INT64.
//
// Each output line is the length, a tab and the 64-bit result as 16 hex
// digits, big-endian, as Hasher prints it.
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

public class FarmHashFingerprint64Reference {
    static long guava(byte[] data, int off, int len) {
        return com.google.common.hash.Hashing.farmHashFingerprint64().hashBytes(data, off, len).asLong();
    }

    static long hash4j(byte[] data, int off, int len) {
        return com.dynatrace.hash4j.hashing.Hashing.farmHashNa().hashBytesToLong(data, off, len);
    }

    static long both(byte[] data, int off, int len) {
        long a = guava(data, off, len);
        long b = hash4j(data, off, len);
        if (a != b) {
            System.err.printf("disagreement at offset %d length %d: %016x %016x%n", off, len, a, b);
            System.exit(1);
        }
        return a;
    }

    static byte[] pattern(int len) {
        byte[] input = new byte[len];
        for (int i = 0; i < len; i++) {
            input[i] = (byte) (i % 251);
        }
        return input;
    }

    static void named(String name, byte[] input) {
        long h = both(input, 0, input.length);
        System.out.printf("%s\t%016x\t%d%n", name, h, h);
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 1 && args[0].equals("named")) {
            for (String text : new String[] {"", "a", "abc", "hello", "123456789",
                    "The quick brown fox jumps over the lazy dog", "1footrue", "2applefalse", "3true"}) {
                named("\"" + text + "\"", text.getBytes(StandardCharsets.UTF_8));
            }
            for (int len : new int[] {64, 65, 128, 129, 192, 193, 65600, 3000000, 4194319}) {
                named("pattern-" + len, pattern(len));
            }
            byte[] a = new byte[1000000];
            Arrays.fill(a, (byte) 'a');
            named("million-a", a);
            return;
        }
        if (args.length == 1) {
            // Setup() of farmhash.cc's self-test.
            byte[] data = new byte[1 << 20];
            long a = 9, b = 777;
            for (int i = 0; i < data.length; i++) {
                a += b;
                b += a;
                a = (a ^ (a >>> 41)) * 0xc3a5c85c97cb3127L;
                b = (b ^ (b >>> 41)) * 0xc3a5c85c97cb3127L + i;
                data[i] = (byte) (b >>> 37);
            }
            int rows = 0;
            for (String line : Files.readAllLines(Path.of(args[0]), StandardCharsets.UTF_8)) {
                if (line.startsWith("#")) {
                    continue;
                }
                String[] f = line.split("\t");
                int off = Integer.parseInt(f[0]);
                int len = Integer.parseInt(f[1]);
                long expected = Long.parseUnsignedLong(f[2], 16);
                long actual = both(data, off, len);
                if (actual != expected) {
                    System.err.printf("row %d: expected %016x, got %016x%n", rows, expected, actual);
                    System.exit(1);
                }
                rows++;
            }
            System.out.println(rows + " rows agree");
            return;
        }
        byte[] input = pattern(4160);
        for (int len = 0; len <= input.length; len++) {
            System.out.printf("%d\t%016x%n", len, both(Arrays.copyOf(input, len), 0, len));
        }
    }
}
