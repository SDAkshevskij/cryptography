package cryptolab2;

import java.math.BigInteger;

public class LabTests {
    private static final NumberTheoryService SERVICE = new NumberTheoryService();
    private static int passed;

    public static void main(String[] args) {
        testLegendreSymbol();
        testJacobiSymbol();
        testEuclideanGcd();
        testExtendedGcd();
        testBinaryGcd();
        testModularPower();
        testEulerPhi();
        testCarmichaelFunction();
        testInvalidArguments();

        System.out.println("ALL TESTS PASSED: " + passed);
    }

    private static void testLegendreSymbol() {
        assertEquals(1, SERVICE.legendreSymbol(n(5), n(11)), "Legendre residue");
        assertEquals(-1, SERVICE.legendreSymbol(n(2), n(11)), "Legendre non-residue");
        assertEquals(0, SERVICE.legendreSymbol(n(22), n(11)), "Legendre divisible value");
    }

    private static void testJacobiSymbol() {
        assertEquals(-1, SERVICE.jacobiSymbol(n(1001), n(9907)), "Jacobi known value");
        assertEquals(0, SERVICE.jacobiSymbol(n(6), n(15)), "Jacobi non-coprime value");
        assertEquals(-1, SERVICE.jacobiSymbol(n(-1), n(7)), "Jacobi negative numerator");
    }

    private static void testEuclideanGcd() {
        assertEquals(n(21), SERVICE.gcdEuclidean(n(252), n(105)), "Euclidean gcd");
        assertEquals(n(12), SERVICE.gcdEuclidean(n(-24), n(36)), "Euclidean negative input");
        assertEquals(n(0), SERVICE.gcdEuclidean(n(0), n(0)), "Euclidean two zeroes");
    }

    private static void testExtendedGcd() {
        BigInteger first = n(-240);
        BigInteger second = n(46);
        ExtendedGcdResult result = SERVICE.gcdExtended(first, second);
        assertEquals(n(2), result.gcd(), "Extended gcd value");
        assertEquals(result.gcd(), first.multiply(result.firstCoefficient())
                        .add(second.multiply(result.secondCoefficient())),
                "Bezout identity");

        ExtendedGcdResult zeroes = SERVICE.gcdExtended(n(0), n(0));
        assertEquals(n(0), zeroes.gcd(), "Extended gcd two zeroes");
    }

    private static void testBinaryGcd() {
        assertEquals(n(21), SERVICE.gcdBinary(n(252), n(105)), "Binary gcd");
        assertEquals(n(12), SERVICE.gcdBinary(n(-24), n(36)), "Binary negative input");
        assertEquals(n(17), SERVICE.gcdBinary(n(0), n(17)), "Binary zero input");
    }

    private static void testModularPower() {
        assertEquals(n(445), SERVICE.modularPower(n(4), n(13), n(497)), "Modular power");
        assertEquals(n(0), SERVICE.modularPower(n(7), n(0), n(1)), "Modular power modulus one");
        assertEquals(n(8), SERVICE.modularPower(n(-2), n(3), n(16)), "Modular power negative base");
    }

    private static void testEulerPhi() {
        long[] values = {1, 2, 9, 36, 97};
        long[] expected = {1, 1, 6, 12, 96};
        for (int i = 0; i < values.length; i++) {
            BigInteger value = n(values[i]);
            BigInteger answer = n(expected[i]);
            assertEquals(answer, SERVICE.eulerPhiByDefinition(value),
                    "Euler definition n=" + value);
            assertEquals(answer, SERVICE.eulerPhiByFactorization(value),
                    "Euler factorization n=" + value);
            assertEquals(answer, SERVICE.eulerPhiByFourier(value),
                    "Euler Fourier n=" + value);
        }
    }

    private static void testCarmichaelFunction() {
        assertEquals(n(1), SERVICE.carmichaelFunction(n(1)), "Carmichael n=1");
        assertEquals(n(2), SERVICE.carmichaelFunction(n(8)), "Carmichael n=8");
        assertEquals(n(4), SERVICE.carmichaelFunction(n(15)), "Carmichael n=15");
        assertEquals(n(4), SERVICE.carmichaelFunction(n(16)), "Carmichael n=16");
        assertEquals(n(6), SERVICE.carmichaelFunction(n(72)), "Carmichael n=72");
        assertEquals(n(80), SERVICE.carmichaelFunction(n(561)), "Carmichael n=561");
    }

    private static void testInvalidArguments() {
        assertThrows(() -> SERVICE.jacobiSymbol(n(1), n(10)), "Jacobi even denominator");
        assertThrows(() -> SERVICE.modularPower(n(2), n(-1), n(5)), "Negative exponent");
        assertThrows(() -> SERVICE.eulerPhiByDefinition(n(0)), "Euler non-positive input");
    }

    private static BigInteger n(long value) {
        return BigInteger.valueOf(value);
    }

    private static void assertEquals(Object expected, Object actual, String name) {
        if (!expected.equals(actual)) {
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
