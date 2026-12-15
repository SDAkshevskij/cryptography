package cryptolab3;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

public class LabMain {
    public static void main(String[] args) throws Exception {
        demonstrateField();
        demonstrateRijndael();
        demonstrateFiles(args);
    }

    private static void demonstrateField() {
        Gf256Service field = new Gf256Service();
        byte aesModulus = (byte) 0x1B;
        System.out.println("GF(2^8):");
        System.out.printf("57 + 83 = %02X%n", field.add((byte) 0x57, (byte) 0x83) & 0xFF);
        System.out.printf("57 * 13 = %02X%n",
                field.multiply((byte) 0x57, (byte) 0x13, aesModulus) & 0xFF);
        System.out.printf("inverse(53) = %02X%n", field.inverse((byte) 0x53, aesModulus) & 0xFF);

        List<Byte> irreducible = field.allIrreducibleDegreeEightPolynomials();
        System.out.println("Irreducible degree-8 polynomials: " + irreducible.size());
        System.out.println(toHexList(irreducible));
        System.out.println("Factors of x^4 + x^2: "
                + field.factor(BigInteger.valueOf(0b10100)).stream()
                .map(BigInteger::toString)
                .toList());

        try {
            field.multiply((byte) 2, (byte) 3, (byte) 0);
        } catch (ReduciblePolynomialException error) {
            System.out.println("Multiplication with reducible modulus was rejected and caught");
        }
        try {
            field.inverse((byte) 2, (byte) 0);
        } catch (ReduciblePolynomialException error) {
            System.out.println("Inverse with reducible modulus was rejected and caught");
        }
    }

    private static void demonstrateRijndael() {
        byte[] source = randomBytes(91, 1);
        source[source.length - 1] = 1;
        byte[] key = randomBytes(16, 2);
        byte[] iv = randomBytes(16, 3);
        int demonstrations = 0;

        for (EncryptionMode mode : EncryptionMode.values()) {
            for (PaddingType padding : PaddingType.values()) {
                CipherContext context = new CipherContext(
                        new Rijndael(128, (byte) 0x1B), key, mode, padding, iv);
                byte[] restored = context.decrypt(context.encrypt(source));
                if (!Arrays.equals(source, restored)) {
                    throw new IllegalStateException("Round trip failed");
                }
                demonstrations++;
            }
        }
        System.out.println("\nModes and paddings checked: " + demonstrations);

        List<Byte> modules = new Gf256Service().allIrreducibleDegreeEightPolynomials();
        int[][] sizes = {{128, 128}, {192, 256}, {256, 192}};
        byte[] selectedModules = {(byte) 0x1B, modules.get(modules.size() - 1), (byte) 0x1B};
        for (int i = 0; i < sizes.length; i++) {
            int blockBits = sizes[i][0];
            int keyBits = sizes[i][1];
            Rijndael cipher = new Rijndael(blockBits, selectedModules[i]);
            cipher.setKey(randomBytes(keyBits / 8, 10 + i));
            byte[] block = randomBytes(blockBits / 8, 20 + i);
            if (!Arrays.equals(block, cipher.decryptBlock(cipher.encryptBlock(block)))) {
                throw new IllegalStateException("Block round trip failed");
            }
            System.out.printf("Rijndael block=%d key=%d modulus=%02X: OK%n",
                    blockBits, keyBits, selectedModules[i] & 0xFF);
        }
    }

    private static void demonstrateFiles(String[] args) throws Exception {
        Path[] inputs;
        if (args.length > 0) {
            inputs = Arrays.stream(args).map(Path::of).toArray(Path[]::new);
        } else {
            inputs = new Path[]{
                    Path.of("../lab1/samples/text.txt"),
                    Path.of("../lab1/samples/image.png"),
                    Path.of("../lab1/samples/red_black.cs")
            };
        }

        Path resultDirectory = Path.of("results");
        Files.createDirectories(resultDirectory);
        byte[] key = randomBytes(32, 30);
        byte[] iv = randomBytes(32, 31);
        CipherContext context = new CipherContext(
                new Rijndael(256, (byte) 0x1B), key,
                EncryptionMode.CBC, PaddingType.PKCS7, iv);

        System.out.println("\nFiles:");
        for (Path input : inputs) {
            if (!Files.isRegularFile(input)) {
                System.out.println(input + ": skipped, file not found");
                continue;
            }
            String name = input.getFileName().toString();
            Path encrypted = resultDirectory.resolve(name + ".encrypted");
            Path restored = resultDirectory.resolve(name + ".restored");
            context.encryptFile(input, encrypted);
            context.decryptFile(encrypted, restored);
            boolean equal = Files.mismatch(input, restored) == -1;
            System.out.println(name + ": " + (equal ? "OK" : "FAILED"));
        }
    }

    private static byte[] randomBytes(int length, int seed) {
        byte[] result = new byte[length];
        new Random(seed).nextBytes(result);
        return result;
    }

    private static String toHexList(List<Byte> values) {
        StringBuilder result = new StringBuilder();
        for (byte value : values) {
            if (!result.isEmpty()) {
                result.append(' ');
            }
            result.append(String.format("%02X", value & 0xFF));
        }
        return result.toString();
    }
}
