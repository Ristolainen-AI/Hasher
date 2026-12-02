// Project-written driver for the Streebog-256 reference sets, computed with
// Bouncy Castle's GOST3411_2012_256Digest (bcprov-jdk18on 1.80.2, the
// MIT-style Bouncy Castle licence), an implementation independent of this
// project. Bouncy Castle writes the hash code lowest byte first, the order
// of the OpenSSL GOST engine, rhash and the Linux kernel, which is the RFC
// 6986 printed value with its bytes reversed. Not part of any build.
//
//   CP=bcprov-jdk18on-1.80.2.jar
//   javac -cp $CP -d out Streebog256Reference.java
//   java -cp $CP:out Streebog256Reference            # reference-lengths.tsv lines
//   java -cp $CP:out Streebog256Reference named      # the named values of cases.tsv
//   java -cp $CP:out Streebog256Reference file PATH
import org.bouncycastle.crypto.digests.GOST3411_2012_256Digest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

public class Streebog256Reference {
    static byte[] pattern(int len) {
        byte[] input = new byte[len];
        for (int i = 0; i < len; i++) {
            input[i] = (byte) (i % 251);
        }
        return input;
    }

    static String hash(byte[] input) {
        GOST3411_2012_256Digest digest = new GOST3411_2012_256Digest();
        digest.update(input, 0, input.length);
        byte[] out = new byte[32];
        digest.doFinal(out, 0);
        return HexFormat.of().formatHex(out);
    }

    public static void main(String[] args) throws Exception {
        String mode = args.length > 0 ? args[0] : "lengths";
        switch (mode) {
            case "lengths" -> {
                byte[] input = pattern(4160);
                for (int len = 0; len <= 4160; len++) {
                    System.out.printf("%d\t%s%n", len, hash(Arrays.copyOf(input, len)));
                }
            }
            case "named" -> {
                System.out.printf("empty\t%s%n", hash(new byte[0]));
                System.out.printf("m1\t%s%n", hash("012345678901234567890123456789012345678901234567890123456789012".getBytes()));
                System.out.printf("abc\t%s%n", hash("abc".getBytes()));
                byte[] million = new byte[1000000];
                Arrays.fill(million, (byte) 'a');
                System.out.printf("million-a\t%s%n", hash(million));
                for (int len : List.of(63, 64, 65, 127, 128, 129, 1000000)) {
                    System.out.printf("pattern-%d\t%s%n", len, hash(pattern(len)));
                }
                byte[] ff = new byte[64];
                Arrays.fill(ff, (byte) 0xff);
                System.out.printf("ff-64\t%s%n", hash(ff));
            }
            case "file" -> System.out.println(hash(Files.readAllBytes(Path.of(args[1]))));
            default -> throw new IllegalArgumentException(mode);
        }
    }
}
