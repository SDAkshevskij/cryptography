package cryptolab4;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class LabTests {
    private static int passed;

    public static void main(String[] args) throws Exception {
        testKnownPrimitiveRoots();
        testPrimitiveRootsAgainstBruteForce();
        testMaximumInput();
        testRootCount();
        testDiffieHellmanMath();
        testKeyLengths();
        testTwoProcesses();
        System.out.println("ALL TESTS PASSED: " + passed);
    }

    private static void testKnownPrimitiveRoots() {
        PrimitiveRootService service = new PrimitiveRootService();
        assertEquals(List.of(1), service.findAll(2), "Roots modulo 2");
        assertEquals(List.of(3), service.findAll(4), "Roots modulo 4");
        assertEquals(List.of(3, 5), service.findAll(7), "Roots modulo 7");
        assertEquals(List.of(2, 5), service.findAll(9), "Roots modulo 9");
        assertEquals(List.of(3, 5), service.findAll(14), "Roots modulo 14");
        assertEquals(List.of(), service.findAll(8), "No roots modulo 8");
        assertEquals(List.of(), service.findAll(12), "No roots modulo 12");
    }

    private static void testPrimitiveRootsAgainstBruteForce() {
        PrimitiveRootService service = new PrimitiveRootService();
        for (int modulus = 2; modulus <= 500; modulus++) {
            List<Integer> expected = bruteForceRoots(modulus, service.eulerPhi(modulus));
            List<Integer> actual = service.findAll(modulus);
            if (!expected.equals(actual)) {
                throw new AssertionError("Roots differ for modulus " + modulus);
            }
        }
        passed++;
        System.out.println("[OK] Primitive roots for every modulus from 2 to 500");
    }

    private static void testMaximumInput() {
        PrimitiveRootService service = new PrimitiveRootService();
        assertEquals(List.of(), service.findAll(100_000), "Maximum composite input");
        assertTrue(!service.findAll(99_991).isEmpty(), "Large prime input");
        assertThrows(() -> service.findAll(100_001), "Input above limit");
    }

    private static void testRootCount() {
        PrimitiveRootService service = new PrimitiveRootService();
        for (int modulus : new int[]{2, 4, 5, 7, 9, 14, 18, 25, 29, 99_991}) {
            int expected = service.eulerPhi(service.eulerPhi(modulus));
            assertEquals(expected, service.findAll(modulus).size(),
                    "Primitive root count modulo " + modulus);
        }
    }

    private static void testDiffieHellmanMath() {
        DiffieHellmanService service = new DiffieHellmanService();
        assertEquals(2048, service.getModulus().bitLength(), "RFC 3526 group size");
        BigInteger firstPrivate = BigInteger.valueOf(123_456_789);
        BigInteger secondPrivate = BigInteger.valueOf(987_654_321);
        BigInteger firstPublic = service.createPublicValue(firstPrivate);
        BigInteger secondPublic = service.createPublicValue(secondPrivate);
        BigInteger firstShared = service.createSharedSecret(secondPublic, firstPrivate);
        BigInteger secondShared = service.createSharedSecret(firstPublic, secondPrivate);
        assertEquals(firstShared, secondShared, "Equal Diffie-Hellman secrets");
        assertArrayEquals(service.deriveKey(firstShared, 32),
                service.deriveKey(secondShared, 32), "Equal derived keys");
    }

    private static void testKeyLengths() {
        DiffieHellmanService service = new DiffieHellmanService();
        BigInteger secret = service.createSharedSecret(
                service.createPublicValue(BigInteger.valueOf(5678)),
                BigInteger.valueOf(1234));
        for (int length : new int[]{8, 16, 24, 32}) {
            assertEquals(length, service.deriveKey(secret, length).length,
                    "Symmetric key length " + length);
        }
    }

    private static void testTwoProcesses() throws Exception {
        ProcessDiffieHellman protocol = new ProcessDiffieHellman();
        assertEquals(8, protocol.exchangeKey(8).length, "DES key between two processes");
        assertEquals(32, protocol.exchangeKey(32).length,
                "Rijndael key between two processes");
        assertThrows(() -> {
            try {
                protocol.exchangeKey(12);
            } catch (RuntimeException error) {
                throw error;
            } catch (Exception error) {
                throw new RuntimeException(error);
            }
        }, "Invalid process key length");
    }

    private static List<Integer> bruteForceRoots(int modulus, int phi) {
        List<Integer> roots = new ArrayList<>();
        for (int candidate = 1; candidate < modulus; candidate++) {
            if (gcd(candidate, modulus) != 1) {
                continue;
            }
            int value = 1;
            int order = 0;
            do {
                value = value * candidate % modulus;
                order++;
            } while (value != 1 && order <= phi);
            if (order == phi) {
                roots.add(candidate);
            }
        }
        return roots;
    }

    private static int gcd(int first, int second) {
        int a = first;
        int b = second;
        while (b != 0) {
            int remainder = a % b;
            a = b;
            b = remainder;
        }
        return a;
    }

    private static void assertEquals(Object expected, Object actual, String name) {
        if (!expected.equals(actual)) {
            throw new AssertionError(name + ": expected=" + expected + ", actual=" + actual);
        }
        passed++;
        System.out.println("[OK] " + name);
    }

    private static void assertArrayEquals(byte[] expected, byte[] actual, String name) {
        if (!Arrays.equals(expected, actual)) {
            throw new AssertionError(name + " failed");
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

    private static void assertThrows(Runnable action, String name) {
        try {
            action.run();
        } catch (IllegalArgumentException expected) {
            passed++;
            System.out.println("[OK] " + name);
            return;
        }
        throw new AssertionError(name + ": exception expected");
    }
}
