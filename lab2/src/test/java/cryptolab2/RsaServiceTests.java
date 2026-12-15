package cryptolab2;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

public class RsaServiceTests {
    private static int passed;

    public static void main(String[] args) {
        testEveryPrimalityTestType();
        testBinaryRoundTrip();
        testEmptyData();
        testRepeatedKeyGeneration();
        testWienerSafetyBound();
        testEncryptedDataValidation();
        testInvalidGeneratorArguments();

        System.out.println("ALL RSA TESTS PASSED: " + passed);
    }

    private static void testEveryPrimalityTestType() {
        byte[] message = "RSA test".getBytes(StandardCharsets.UTF_8);
        for (RsaService.PrimalityTestType type : RsaService.PrimalityTestType.values()) {
            RsaService service = new RsaService(type, 0.999, 20);
            assertArrayEquals(message, service.decrypt(service.encrypt(message)),
                    "RSA round trip with " + type);
        }
    }

    private static void testBinaryRoundTrip() {
        RsaService service = service();
        byte[] data = {
                0, 0, 1, -1, -128, 127, 0, 42, 0, 0,
                10, 20, 30, 40, 50, 60, 70, 80, 90
        };
        RsaService.EncryptedData encrypted = service.encrypt(data);
        assertArrayEquals(data, service.decrypt(encrypted),
                "RSA binary data with leading zeroes");
        assertTrue(encrypted.blocks().size() > 1, "RSA splits long input into blocks");
        assertThrowsUnsupported(
                () -> encrypted.blocks().add(BigInteger.ZERO),
                "Encrypted block collection is immutable");
    }

    private static void testEmptyData() {
        RsaService service = service();
        RsaService.EncryptedData encrypted = service.encrypt(new byte[0]);
        assertEquals(0, encrypted.blocks().size(), "Empty data has no encrypted blocks");
        assertArrayEquals(new byte[0], service.decrypt(encrypted), "Empty data round trip");
    }

    private static void testRepeatedKeyGeneration() {
        RsaService service = service();
        byte[] data = {1, 2, 3, 4, 5};
        RsaService.EncryptedData oldEncrypted = service.encrypt(data);
        BigInteger oldModulus = service.getKeyPair().publicKey().modulus();

        RsaService.KeyPair newPair = service.generateNewKeyPair();
        if (newPair.publicKey().modulus().equals(oldModulus)) {
            newPair = service.generateNewKeyPair();
        }

        assertFalse(newPair.publicKey().modulus().equals(oldModulus),
                "Repeated generation replaces the key pair");
        assertArrayEquals(data, service.decrypt(service.encrypt(data)),
                "Round trip after key regeneration");
        assertThrowsIllegalArgument(() -> service.decrypt(oldEncrypted),
                "Old ciphertext is rejected after key regeneration");
    }

    private static void testWienerSafetyBound() {
        RsaService service = service();
        RsaService.KeyPair pair = service.getKeyPair();
        BigInteger modulus = pair.publicKey().modulus();
        BigInteger privateExponent = pair.privateKey().exponent();
        BigInteger conservativeLimit = BigInteger.ONE.shiftLeft((modulus.bitLength() + 3) / 4);
        assertTrue(privateExponent.compareTo(conservativeLimit) > 0,
                "Private exponent exceeds conservative Wiener bound");
    }

    private static void testEncryptedDataValidation() {
        RsaService service = service();
        BigInteger modulus = service.getKeyPair().publicKey().modulus();
        RsaService.EncryptedData wrongBlockCount =
                new RsaService.EncryptedData(List.of(), 1, modulus);
        assertThrowsIllegalArgument(() -> service.decrypt(wrongBlockCount),
                "Ciphertext block count validation");

        RsaService.EncryptedData outOfRangeBlock =
                new RsaService.EncryptedData(List.of(modulus), 1, modulus);
        assertThrowsIllegalArgument(() -> service.decrypt(outOfRangeBlock),
                "Ciphertext block range validation");
    }

    private static void testInvalidGeneratorArguments() {
        assertThrowsIllegalArgument(
                () -> new RsaService(RsaService.PrimalityTestType.MILLER_RABIN, 0.49, 20),
                "RSA probability below range");
        assertThrowsIllegalArgument(
                () -> new RsaService(RsaService.PrimalityTestType.MILLER_RABIN, 1.0, 20),
                "RSA probability upper bound");
        assertThrowsIllegalArgument(
                () -> new RsaService(RsaService.PrimalityTestType.MILLER_RABIN, 0.99, 15),
                "RSA prime bit length validation");
    }

    private static RsaService service() {
        return new RsaService(RsaService.PrimalityTestType.MILLER_RABIN, 0.999, 24);
    }

    private static void assertArrayEquals(byte[] expected, byte[] actual, String name) {
        if (!Arrays.equals(expected, actual)) {
            throw new AssertionError(name + ": arrays differ");
        }
        passed++;
        System.out.println("[OK] " + name);
    }

    private static void assertEquals(int expected, int actual, String name) {
        if (expected != actual) {
            throw new AssertionError(name + ": expected=" + expected + ", actual=" + actual);
        }
        passed++;
        System.out.println("[OK] " + name);
    }

    private static void assertTrue(boolean value, String name) {
        if (!value) {
            throw new AssertionError(name + ": expected true");
        }
        passed++;
        System.out.println("[OK] " + name);
    }

    private static void assertFalse(boolean value, String name) {
        assertTrue(!value, name);
    }

    private static void assertThrowsIllegalArgument(Runnable action, String name) {
        try {
            action.run();
        } catch (IllegalArgumentException expected) {
            passed++;
            System.out.println("[OK] " + name);
            return;
        }
        throw new AssertionError(name + ": expected IllegalArgumentException");
    }

    private static void assertThrowsUnsupported(Runnable action, String name) {
        try {
            action.run();
        } catch (UnsupportedOperationException expected) {
            passed++;
            System.out.println("[OK] " + name);
            return;
        }
        throw new AssertionError(name + ": expected UnsupportedOperationException");
    }
}
