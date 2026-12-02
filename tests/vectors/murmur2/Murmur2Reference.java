// Project-written generator of reference-lengths.tsv and
// reference-lengths-seed-9747b28c.tsv: MurmurHash2 of every prefix length
// 0..=4160 of the input byte i = (i % 251), computed with Apache Commons Codec
// (org.apache.commons.codec.digest.MurmurHash2.hash32, Apache-2.0), an
// implementation independent of this project. Not part of any build.
//
//   javac -cp commons-codec-1.17.1.jar -d out Murmur2Reference.java
//   java -cp commons-codec-1.17.1.jar:out Murmur2Reference 0
//   java -cp commons-codec-1.17.1.jar:out Murmur2Reference 9747b28c
//
// The argument is the seed in hex. Each line is the length, a tab and the
// digest as Hasher writes it: the 32-bit result's bytes little-endian.
import org.apache.commons.codec.digest.MurmurHash2;

public class Murmur2Reference {
    public static void main(String[] args) {
        int seed = (int) Long.parseLong(args[0], 16);
        byte[] input = new byte[4160];
        for (int i = 0; i < input.length; i++) {
            input[i] = (byte) (i % 251);
        }
        for (int len = 0; len <= input.length; len++) {
            int h = MurmurHash2.hash32(input, len, seed);
            System.out.printf("%d\t%02x%02x%02x%02x%n", len,
                h & 0xff, (h >>> 8) & 0xff, (h >>> 16) & 0xff, h >>> 24);
        }
    }
}
