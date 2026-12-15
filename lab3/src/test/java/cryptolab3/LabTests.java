package cryptolab3;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

public class LabTests {
    private static int passed;

    public static void main(String[] args) throws Exception {
        testFieldArithmetic();
        testIrreduciblePolynomials();
        testAllFieldInverses();
        testFactorization();
        testFactorizationRange();
        testReducibleModulusException();
        testAesKnownVector();
        testExtendedRijndaelKnownVectors();
        testAllBlockAndKeySizes();
        testRoundKeyReuse();
        testModesAndPaddings();
        testFileRoundTrip();
        System.out.println("ALL TESTS PASSED: " + passed);
    }

    private static void testFieldArithmetic() {
        Gf256Service field = new Gf256Service();
        byte modulus = (byte) 0x1B;
        assertEquals(0xD4, field.add((byte) 0x57, (byte) 0x83) & 0xFF, "GF addition");
        assertEquals(0xFE, field.multiply((byte) 0x57, (byte) 0x13, modulus) & 0xFF,
                "GF multiplication");
        assertEquals(0xCA, field.inverse((byte) 0x53, modulus) & 0xFF, "GF inverse");
        assertEquals(1, field.multiply((byte) 0x53,
                field.inverse((byte) 0x53, modulus), modulus) & 0xFF,
                "GF inverse verification");
    }

    private static void testIrreduciblePolynomials() {
        Gf256Service field = new Gf256Service();
        List<Byte> polynomials = field.allIrreducibleDegreeEightPolynomials();
        assertEquals(30, polynomials.size(), "Thirty irreducible degree-8 polynomials");
        assertTrue(polynomials.contains((byte) 0x1B), "AES polynomial is irreducible");
        assertFalse(field.isIrreducible((byte) 0), "x^8 is reducible");
    }

    private static void testAllFieldInverses() {
        Gf256Service field = new Gf256Service();
        for (byte modulus : field.allIrreducibleDegreeEightPolynomials()) {
            for (int value = 1; value < 256; value++) {
                byte inverse = field.inverse((byte) value, modulus);
                if ((field.multiply((byte) value, inverse, modulus) & 0xFF) != 1) {
                    throw new AssertionError("Invalid inverse");
                }
            }
        }
        passed++;
        System.out.println("[OK] All nonzero field elements have inverses");
    }

    private static void testFactorization() {
        Gf256Service field = new Gf256Service();
        List<BigInteger> factors = field.factor(BigInteger.valueOf(0b10100));
        assertEquals(List.of(
                BigInteger.valueOf(2), BigInteger.valueOf(2),
                BigInteger.valueOf(3), BigInteger.valueOf(3)), factors,
                "Polynomial factorization");
        assertEquals(List.of(BigInteger.valueOf(0x11B)),
                field.factor(BigInteger.valueOf(0x11B)), "Irreducible polynomial factorization");
    }

    private static void testFactorizationRange() {
        Gf256Service field = new Gf256Service();
        for (int value = 1; value < 1024; value++) {
            BigInteger product = BigInteger.ONE;
            for (BigInteger factor : field.factor(BigInteger.valueOf(value))) {
                product = polynomialMultiply(product, factor);
            }
            if (!product.equals(BigInteger.valueOf(value))) {
                throw new AssertionError("Factorization failed for " + value);
            }
        }
        passed++;
        System.out.println("[OK] Polynomial factorization range");
    }

    private static BigInteger polynomialMultiply(BigInteger first, BigInteger second) {
        BigInteger result = BigInteger.ZERO;
        for (int bit = 0; bit < second.bitLength(); bit++) {
            if (second.testBit(bit)) {
                result = result.xor(first.shiftLeft(bit));
            }
        }
        return result;
    }

    private static void testReducibleModulusException() {
        Gf256Service field = new Gf256Service();
        assertThrows(ReduciblePolynomialException.class,
                () -> field.multiply((byte) 2, (byte) 3, (byte) 0),
                "Multiplication rejects reducible modulus");
        assertThrows(ReduciblePolynomialException.class,
                () -> field.inverse((byte) 2, (byte) 0),
                "Inverse rejects reducible modulus");
        assertThrows(ReduciblePolynomialException.class,
                () -> new Rijndael(128, (byte) 0),
                "Rijndael rejects reducible modulus");
    }

    private static void testAesKnownVector() {
        Rijndael cipher = new Rijndael(128, (byte) 0x1B);
        cipher.setKey(hex("000102030405060708090A0B0C0D0E0F"));
        byte[] plain = hex("00112233445566778899AABBCCDDEEFF");
        byte[] encrypted = cipher.encryptBlock(plain);
        assertArrayEquals(hex("69C4E0D86A7B0430D8CDB78070B4C55A"), encrypted,
                "AES-128 known encryption vector");
        assertArrayEquals(plain, cipher.decryptBlock(encrypted),
                "AES-128 known decryption vector");
    }

    private static void testExtendedRijndaelKnownVectors() {
        assertKnownVector(192, 16,
                "A92732EB488D8BB98ECD8D95DC9C02E052F250AD369B3849");
        assertKnownVector(192, 24,
                "C6348BE20007BAC4A8BD62890C8147A2432E760E9A9F9AB8");
        assertKnownVector(192, 32,
                "17004E806FAEF168FC9CD56F98F070982075C70C8132B945");
        assertKnownVector(256, 16,
                "A693B288DF7DAE5B1757640276439230DB77C4CD7A871E24D6162E54AF434891");
        assertKnownVector(256, 24,
                "F927363EF5B3B4984A9EB9109844152EC167F08102644E3F9028070433DF9F2A");
        assertKnownVector(256, 32,
                "C6227E7740B7E53B5CB77865278EAB0726F62366D9AABAD908936123A1FC8AF3");
    }

    private static void assertKnownVector(int blockBits, int keyBytes, String expectedHex) {
        Rijndael cipher = new Rijndael(blockBits, (byte) 0x1B);
        cipher.setKey(new byte[keyBytes]);
        byte[] plain = new byte[blockBits / 8];
        byte[] encrypted = cipher.encryptBlock(plain);
        assertArrayEquals(hex(expectedHex), encrypted,
                "Rijndael known vector block=" + blockBits + " key=" + keyBytes * 8);
        assertArrayEquals(plain, cipher.decryptBlock(encrypted),
                "Rijndael known decryption block=" + blockBits + " key=" + keyBytes * 8);
    }

    private static void testAllBlockAndKeySizes() {
        List<Byte> modules = new Gf256Service().allIrreducibleDegreeEightPolynomials();
        byte[] selectedModules = {modules.get(0), modules.get(modules.size() - 1)};
        for (int blockBits : new int[]{128, 192, 256}) {
            for (int keyBytes : new int[]{16, 24, 32}) {
                for (byte modulus : selectedModules) {
                    Rijndael cipher = new Rijndael(blockBits, modulus);
                    cipher.setKey(data(keyBytes, blockBits + keyBytes + (modulus & 0xFF)));
                    byte[] plain = data(blockBits / 8, keyBytes + blockBits);
                    assertArrayEquals(plain, cipher.decryptBlock(cipher.encryptBlock(plain)),
                            "Rijndael block=" + blockBits + " key=" + keyBytes * 8
                                    + " modulus=" + Integer.toHexString(modulus & 0xFF));
                }
            }
        }
    }

    private static void testRoundKeyReuse() {
        Rijndael cipher = new Rijndael(192, (byte) 0x1B);
        cipher.setKey(data(32, 1));
        byte[] first = data(24, 2);
        byte[] second = data(24, 3);
        byte[] firstEncrypted = cipher.encryptBlock(first);
        byte[] secondEncrypted = cipher.encryptBlock(second);
        assertArrayEquals(first, cipher.decryptBlock(firstEncrypted), "Round keys reused for first block");
        assertArrayEquals(second, cipher.decryptBlock(secondEncrypted), "Round keys reused for second block");
    }

    private static void testModesAndPaddings() {
        byte[] key = data(24, 4);
        byte[] iv = data(16, 5);
        byte[] delta = data(16, 6);
        byte[] source = data(77, 7);
        source[source.length - 1] = 1;

        for (EncryptionMode mode : EncryptionMode.values()) {
            for (PaddingType padding : PaddingType.values()) {
                CipherContext context = new CipherContext(
                        new Rijndael(128, (byte) 0x1B), key, mode, padding, iv, delta);
                assertArrayEquals(source, context.decrypt(context.encrypt(source)),
                        mode + " with " + padding);
            }
        }
    }

    private static void testFileRoundTrip() throws Exception {
        Path directory = Files.createTempDirectory("cryptolab3-");
        Path source = directory.resolve("source.bin");
        Path encrypted = directory.resolve("encrypted.bin");
        Path restored = directory.resolve("restored.bin");
        byte[] data = data(1000, 8);
        Files.write(source, data);
        CipherContext context = new CipherContext(
                new Rijndael(256, (byte) 0x1B), data(32, 9),
                EncryptionMode.CBC, PaddingType.PKCS7, data(32, 10));
        context.encryptFile(source, encrypted);
        context.decryptFile(encrypted, restored);
        assertArrayEquals(data, Files.readAllBytes(restored), "File encryption round trip");
    }

    private static byte[] data(int length, int seed) {
        byte[] result = new byte[length];
        new Random(seed).nextBytes(result);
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
            throw new AssertionError(name + " failed");
        }
        passed++;
        System.out.println("[OK] " + name);
    }

    private static void assertEquals(Object expected, Object actual, String name) {
        if (!expected.equals(actual)) {
            throw new AssertionError(name + ": expected=" + expected + ", actual=" + actual);
        }
        passed++;
        System.out.println("[OK] " + name);
    }

    private static void assertTrue(boolean value, String name) {
        if (!value) {
            throw new AssertionError(name + " failed");
        }
        passed++;
        System.out.println("[OK] " + name);
    }

    private static void assertFalse(boolean value, String name) {
        assertTrue(!value, name);
    }

    private static void assertThrows(Class<? extends Throwable> type, Runnable action, String name) {
        try {
            action.run();
        } catch (Throwable error) {
            if (type.isInstance(error)) {
                passed++;
                System.out.println("[OK] " + name);
                return;
            }
            throw new AssertionError(name + ": wrong exception", error);
        }
        throw new AssertionError(name + ": exception expected");
    }
}
