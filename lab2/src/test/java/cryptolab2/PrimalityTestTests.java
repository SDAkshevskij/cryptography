package cryptolab2;

import java.math.BigInteger;

public class PrimalityTestTests {
    private static int passed;

    public static void main(String[] args) {
        testTemplateMethodAndProbability();
        testCommonCases();
        testFermatIteration();
        testSolovayStrassenIteration();
        testMillerRabinIteration();
        testInvalidProbability();

        System.out.println("ALL PRIMALITY TESTS PASSED: " + passed);
    }

    private static void testTemplateMethodAndProbability() {
        FermatPrimalityTest fermat = new FermatPrimalityTest();
        MillerRabinPrimalityTest millerRabin = new MillerRabinPrimalityTest();

        assertEquals(1, fermat.calculateIterationCount(0.5), "Fermat rounds for 0.5");
        assertEquals(3, fermat.calculateIterationCount(0.875), "Fermat rounds for 0.875");
        assertEquals(1, millerRabin.calculateIterationCount(0.5), "Miller-Rabin rounds for 0.5");
        assertEquals(2, millerRabin.calculateIterationCount(0.9375),
                "Miller-Rabin rounds for 0.9375");
    }

    private static void testCommonCases() {
        PrimalityTest[] tests = {
                new FermatPrimalityTest(),
                new SolovayStrassenPrimalityTest(),
                new MillerRabinPrimalityTest()
        };

        for (PrimalityTest test : tests) {
            String name = test.getClass().getSimpleName();
            assertFalse(test.isProbablyPrime(n(-7), 0.99), name + " negative number");
            assertFalse(test.isProbablyPrime(n(1), 0.99), name + " one");
            assertTrue(test.isProbablyPrime(n(2), 0.99), name + " two");
            assertTrue(test.isProbablyPrime(n(3), 0.99), name + " three");
            assertTrue(test.isProbablyPrime(n(97), 0.999), name + " odd prime");
            assertFalse(test.isProbablyPrime(n(100), 0.999), name + " even composite");
            assertFalse(test.isProbablyPrime(n(9), 0.999), name + " odd composite");
        }
    }

    private static void testFermatIteration() {
        FermatPrimalityTest test = new FermatPrimalityTest();
        assertTrue(test.performIteration(n(341), n(2)), "Fermat pseudoprime base");
        assertFalse(test.performIteration(n(341), n(3)), "Fermat witness");
    }

    private static void testSolovayStrassenIteration() {
        SolovayStrassenPrimalityTest test = new SolovayStrassenPrimalityTest();
        assertTrue(test.performIteration(n(97), n(5)), "Solovay-Strassen prime iteration");
        assertFalse(test.performIteration(n(9), n(2)), "Solovay-Strassen witness");
    }

    private static void testMillerRabinIteration() {
        MillerRabinPrimalityTest test = new MillerRabinPrimalityTest();
        assertTrue(test.performIteration(n(2047), n(2)), "Miller-Rabin strong liar");
        assertFalse(test.performIteration(n(2047), n(3)), "Miller-Rabin witness");
    }

    private static void testInvalidProbability() {
        PrimalityTest test = new MillerRabinPrimalityTest();
        assertThrows(() -> test.isProbablyPrime(n(17), 0.49), "Probability below range");
        assertThrows(() -> test.isProbablyPrime(n(17), 1.0), "Probability at upper bound");
        assertThrows(() -> test.isProbablyPrime(n(17), Double.NaN), "NaN probability");
    }

    private static BigInteger n(long value) {
        return BigInteger.valueOf(value);
    }

    private static void assertTrue(boolean value, String name) {
        if (!value) {
            throw new AssertionError(name + ": expected true");
        }
        passed++;
        System.out.println("[OK] " + name);
    }

    private static void assertFalse(boolean value, String name) {
        if (value) {
            throw new AssertionError(name + ": expected false");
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

    private static void assertThrows(Runnable action, String name) {
        try {
            action.run();
        } catch (IllegalArgumentException expected) {
            passed++;
            System.out.println("[OK] " + name);
            return;
        }
        throw new AssertionError(name + ": expected IllegalArgumentException");
    }
}
