// Project-written driver for the KT128 reference sets, computed with Bouncy
// Castle's Kangaroo.KangarooTwelve (bcprov-jdk18on 1.80.2, MIT-style Bouncy
// Castle licence), an implementation independent of this project. Bouncy
// Castle implements KangarooTwelve from the Keccak team's paper and the CFRG
// drafts that became RFC 9861; its KangarooTwelve is KT128 of the RFC (its
// MarsupilamiFourteen is not KT256). Not part of any build.
//
//   CP=bcprov-jdk18on-1.80.2.jar
//   javac -cp $CP -d out Kt128Reference.java
//   java -cp $CP:out Kt128Reference rfc FILE   # recompute every row of rfc9861-kt128.tsv
//   java -cp $CP:out Kt128Reference lengths    # reference-lengths.tsv
//   java -cp $CP:out Kt128Reference named      # the named values of cases.tsv
//   java -cp $CP:out Kt128Reference file PATH [BYTES]
//
// The input of `lengths` is every prefix length 0..=4160 of byte i = i % 251,
// and each line is the length and the 32-byte output as 64 hex digits.
import org.bouncycastle.crypto.digests.Kangaroo;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.List;

public class Kt128Reference {
    static byte[] pattern(int len) {
        byte[] input = new byte[len];
        for (int i = 0; i < len; i++) {
            input[i] = (byte) (i % 251);
        }
        return input;
    }

    static byte[] recipe(String recipe) {
        if (recipe.equals("empty")) {
            return new byte[0];
        }
        if (recipe.startsWith("ptn(")) {
            return pattern(Integer.parseInt(recipe.substring(4, recipe.length() - 1)));
        }
        if (recipe.startsWith("ff*")) {
            byte[] out = new byte[Integer.parseInt(recipe.substring(3))];
            java.util.Arrays.fill(out, (byte) 0xff);
            return out;
        }
        throw new IllegalArgumentException(recipe);
    }

    static byte[] kt128(byte[] message, byte[] custom, int len) {
        Kangaroo.KangarooTwelve digest = new Kangaroo.KangarooTwelve();
        digest.init(new Kangaroo.KangarooParameters.Builder().setPersonalisation(custom).build());
        digest.update(message, 0, message.length);
        byte[] out = new byte[len];
        digest.doFinal(out, 0, len);
        return out;
    }

    static String hex(byte[] bytes) {
        return HexFormat.of().formatHex(bytes);
    }

    public static void main(String[] args) throws Exception {
        String mode = args.length > 0 ? args[0] : "lengths";
        switch (mode) {
            case "rfc" -> {
                int rows = 0;
                for (String line : Files.readAllLines(Path.of(args[1]))) {
                    if (line.isEmpty() || line.startsWith("#")) {
                        continue;
                    }
                    String[] f = line.split("\t");
                    int len = Integer.parseInt(f[2]);
                    byte[] out = kt128(recipe(f[0]), recipe(f[1]), len);
                    String got = hex(out);
                    if (f[3].equals("last")) {
                        got = got.substring(got.length() - f[4].length());
                    }
                    System.out.printf("%s\t%s\t%d\t%s%n", f[0], f[1], len, got.equals(f[4]) ? "OK" : "MISMATCH " + got);
                    rows++;
                }
                System.out.println(rows + " rows");
            }
            case "lengths" -> {
                byte[] input = pattern(4160);
                for (int len = 0; len <= 4160; len++) {
                    byte[] message = java.util.Arrays.copyOf(input, len);
                    System.out.printf("%d\t%s%n", len, hex(kt128(message, new byte[0], 32)));
                }
            }
            case "named" -> {
                for (int len : List.of(8190, 8191, 8192, 8193, 16382, 16383, 16384, 16385, 16386, 24575, 24576, 24577, 65536, 1000000)) {
                    System.out.printf("pattern-%d\t32\t%s%n", len, hex(kt128(pattern(len), new byte[0], 32)));
                }
                System.out.printf("abc\t32\t%s%n", hex(kt128("abc".getBytes(), new byte[0], 32)));
                byte[] million = new byte[1000000];
                java.util.Arrays.fill(million, (byte) 'a');
                System.out.printf("million-a\t32\t%s%n", hex(kt128(million, new byte[0], 32)));
                for (int len : List.of(1, 16, 64, 167, 168, 169, 336, 1000)) {
                    System.out.printf("empty\t%d\t%s%n", len, hex(kt128(new byte[0], new byte[0], len)));
                }
                byte[] longOut = kt128(pattern(8192), new byte[0], 65536);
                System.out.printf("pattern-8192\t65536-last32\t%s%n", hex(java.util.Arrays.copyOfRange(longOut, 65536 - 32, 65536)));
                byte[] emptyLong = kt128(new byte[0], new byte[0], 65536);
                System.out.printf("empty\t65536-last32\t%s%n", hex(java.util.Arrays.copyOfRange(emptyLong, 65536 - 32, 65536)));
            }
            case "file" -> {
                byte[] data = Files.readAllBytes(Path.of(args[1]));
                int len = args.length > 2 ? Integer.parseInt(args[2]) : 32;
                System.out.println(hex(kt128(data, new byte[0], len)));
            }
            default -> throw new IllegalArgumentException(mode);
        }
    }
}
