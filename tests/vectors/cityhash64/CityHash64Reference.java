// Project-written generator of reference-lengths.tsv: CityHash64 of every
// prefix length 0..=4160 of the input byte i = (i % 251), computed with the
// CityHash64 port in the Kotlin compiler
// (org.jetbrains.kotlin.backend.common.serialization.CityHashKt.cityHash64,
// Apache-2.0), an implementation independent of this project. Not part of
// any build.
//
//   CP=kotlin-compiler-embeddable-2.2.21.jar:kotlin-stdlib-2.2.21.jar
//   javac -cp $CP -d out CityHash64Reference.java
//   java -cp $CP:out CityHash64Reference
//
// Each line is the length, a tab and the 64-bit result as 16 hex digits,
// big-endian, as Hasher prints it.
import java.util.Arrays;
import org.jetbrains.kotlin.backend.common.serialization.CityHashKt;

public class CityHash64Reference {
    public static void main(String[] args) {
        byte[] input = new byte[4160];
        for (int i = 0; i < input.length; i++) {
            input[i] = (byte) (i % 251);
        }
        for (int len = 0; len <= input.length; len++) {
            byte[] prefix = Arrays.copyOf(input, len);
            System.out.printf("%d\t%016x%n", len, CityHashKt.cityHash64(prefix, 0, len));
        }
    }
}
