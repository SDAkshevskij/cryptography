package cryptolab1;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Random;

public class LabTests {
    private static int passed = 0;

    public static void main(String[] args) throws Exception {
        testBitPermutation();
        testDESKnownVector();
        testDESBlockRoundTrip();
        testDEALBlockRoundTrip();
        testAllModesWithDES();
        testAllModesWithDEAL();
        testAllPaddings();
        testResultHolder();
        testFileRoundTrip();

        System.out.println("ALL TESTS PASSED: " + passed);
    }

    private static void testBitPermutation() {
        byte[] value = {(byte) 0b10110010};
        int[] p = {1, 8, 2, 7, 3, 6, 4, 5};
        byte[] result = BitPermutation.permute(value, p, BitOrder.MOST_SIGNIFICANT_FIRST, 1);
        assertArrayEquals(new byte[]{(byte) 0b10011010}, result, "Bit permutation");
    }

    private static void testDESKnownVector() {
        DES des = new DES();
        byte[] key = hex("133457799BBCDFF1");
        byte[] plain = hex("0123456789ABCDEF");
        byte[] expected = hex("85E813540F0AB405");
        des.setKey(key);
        byte[] encrypted = des.encryptBlock(plain);
        assertArrayEquals(expected, encrypted, "DES known encryption vector");
        assertArrayEquals(plain, des.decryptBlock(encrypted), "DES known decryption vector");
    }

    private static void testDESBlockRoundTrip() {
        DES des = new DES();
        des.setKey(hex("0E329232EA6D0D73"));
        byte[] plain = hex("8787878787878787");
        assertArrayEquals(plain, des.decryptBlock(des.encryptBlock(plain)), "DES block round trip");
    }

    private static void testDEALBlockRoundTrip() {
        byte[] plain = hex("00112233445566778899AABBCCDDEEFF");
        for (int keySize : new int[]{16, 24, 32}) {
            DEAL deal = new DEAL();
            byte[] key = sequentialBytes(keySize);
            deal.setKey(key);
            byte[] encrypted = deal.encryptBlock(plain);
            byte[] decrypted = deal.decryptBlock(encrypted);
            assertArrayEquals(plain, decrypted, "DEAL block round trip keySize=" + keySize);
        }
    }

    private static void testAllModesWithDES() {
        byte[] data = deterministicData(173);
        byte[] key = hex("133457799BBCDFF1");
        for (EncryptionMode mode : EncryptionMode.values()) {
            SymmetricCipherContext context = context(new DES(), key, mode, PaddingType.PKCS7);
            byte[] encrypted = context.encryptAsync(data).join();
            byte[] decrypted = context.decryptAsync(encrypted).join();
            assertArrayEquals(data, decrypted, "DES mode " + mode);
        }
    }

    private static void testAllModesWithDEAL() {
        byte[] data = deterministicData(173);
        byte[] key = sequentialBytes(16);
        for (EncryptionMode mode : EncryptionMode.values()) {
            SymmetricCipherContext context = context(new DEAL(), key, mode, PaddingType.PKCS7);
            byte[] encrypted = context.encryptAsync(data).join();
            byte[] decrypted = context.decryptAsync(encrypted).join();
            assertArrayEquals(data, decrypted, "DEAL mode " + mode);
        }
    }

    private static void testAllPaddings() {
        byte[] key = hex("133457799BBCDFF1");
        byte[] data = deterministicData(37);
        data[data.length - 1] = 0x55; // ZEROS padding is unambiguous for this test.

        for (PaddingType padding : PaddingType.values()) {
            SymmetricCipherContext context = context(new DES(), key, EncryptionMode.CBC, padding);
            byte[] encrypted = context.encryptAsync(data).join();
            byte[] decrypted = context.decryptAsync(encrypted).join();
            assertArrayEquals(data, decrypted, "Padding " + padding);
        }
    }

    private static void testResultHolder() {
        byte[] data = deterministicData(31);
        SymmetricCipherContext context = context(
                new DES(), hex("133457799BBCDFF1"), EncryptionMode.CTR, PaddingType.PKCS7);
        ByteArrayResult encrypted = new ByteArrayResult();
        ByteArrayResult decrypted = new ByteArrayResult();
        context.encryptAsync(data, encrypted).join();
        context.decryptAsync(encrypted.getValue(), decrypted).join();
        assertArrayEquals(data, decrypted.getValue(), "ByteArrayResult overload");
    }

    private static void testFileRoundTrip() throws Exception {
        Path dir = Files.createTempDirectory("cryptolab1-test");
        Path input = dir.resolve("input.bin");
        Path encrypted = dir.resolve("encrypted.bin");
        Path decrypted = dir.resolve("decrypted.bin");
        byte[] data = deterministicData(1001);
        Files.write(input, data);

        SymmetricCipherContext context = context(
                new DEAL(), sequentialBytes(24), EncryptionMode.CBC, PaddingType.PKCS7);
        context.encryptAsync(input.toString(), encrypted.toString()).join();
        context.decryptAsync(encrypted.toString(), decrypted.toString()).join();
        assertArrayEquals(data, Files.readAllBytes(decrypted), "File round trip");
    }

    private static SymmetricCipherContext context(ISymmetricCipher cipher, byte[] key,
                                                   EncryptionMode mode, PaddingType padding) {
        if (mode == EncryptionMode.ECB) {
            return new SymmetricCipherContext(cipher, key, mode, padding);
        }
        byte[] iv = deterministicData(cipher.getBlockSize());
        if (mode == EncryptionMode.RANDOM_DELTA) {
            byte[] delta = new byte[cipher.getBlockSize()];
            delta[delta.length - 1] = 0x13;
            return new SymmetricCipherContext(cipher, key, mode, padding, iv, delta);
        }
        return new SymmetricCipherContext(cipher, key, mode, padding, iv);
    }

    private static byte[] deterministicData(int length) {
        byte[] data = new byte[length];
        new Random(123456789L + length).nextBytes(data);
        return data;
    }

    private static byte[] sequentialBytes(int length) {
        byte[] result = new byte[length];
        for (int i = 0; i < length; i++) {
            result[i] = (byte) i;
        }
        return result;
    }

    private static byte[] hex(String value) {
        byte[] result = new byte[value.length() / 2];
        for (int i = 0; i < result.length; i++) {
            result[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
        }
        return result;
    }

    private static void assertArrayEquals(byte[] expected, byte[] actual, String name) {
        if (!Arrays.equals(expected, actual)) {
            throw new AssertionError(name + " failed\nexpected=" + toHex(expected)
                    + "\nactual  =" + toHex(actual));
        }
        passed++;
        System.out.println("[OK] " + name);
    }

    private static String toHex(byte[] data) {
        StringBuilder builder = new StringBuilder();
        for (byte b : data) {
            builder.append(String.format("%02X", b & 0xFF));
        }
        return builder.toString();
    }
}
