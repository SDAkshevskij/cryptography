package cryptolab3;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

public final class Gf256Service {
    private static final BigInteger ZERO = BigInteger.ZERO;
    private static final BigInteger ONE = BigInteger.ONE;

    public byte add(byte first, byte second) {
        return (byte) (first ^ second);
    }

    public byte multiply(byte first, byte second, byte modulus) {
        requireIrreducible(modulus);
        return multiplyInField(first, second, modulus);
    }

    public byte inverse(byte value, byte modulus) {
        requireIrreducible(modulus);
        if (value == 0) {
            throw new ArithmeticException("Zero has no multiplicative inverse");
        }
        return powerInField(value, 254, modulus);
    }

    public boolean isIrreducible(byte polynomial) {
        return isIrreduciblePolynomial(unsignedDegreeEightPolynomial(polynomial));
    }

    public List<Byte> allIrreducibleDegreeEightPolynomials() {
        List<Byte> result = new ArrayList<>();
        for (int value = 0; value < 256; value++) {
            byte polynomial = (byte) value;
            if (isIrreducible(polynomial)) {
                result.add(polynomial);
            }
        }
        return List.copyOf(result);
    }

    public List<BigInteger> factor(BigInteger polynomial) {
        if (polynomial == null || polynomial.signum() <= 0) {
            throw new IllegalArgumentException("Polynomial must be positive");
        }
        List<BigInteger> result = new ArrayList<>();
        BigInteger remaining = polynomial;
        while (!remaining.equals(ONE)) {
            BigInteger divisor = findIrreducibleFactor(remaining);
            result.add(divisor);
            remaining = divideExactly(remaining, divisor);
        }
        return List.copyOf(result);
    }

    byte multiplyInField(byte first, byte second, byte modulus) {
        int a = first & 0xFF;
        int b = second & 0xFF;
        int reduction = modulus & 0xFF;
        int result = 0;
        for (int i = 0; i < 8; i++) {
            if ((b & 1) != 0) {
                result ^= a;
            }
            boolean highBit = (a & 0x80) != 0;
            a = (a << 1) & 0xFF;
            if (highBit) {
                a ^= reduction;
            }
            b >>>= 1;
        }
        return (byte) result;
    }

    byte inverseOrZero(byte value, byte modulus) {
        return value == 0 ? 0 : powerInField(value, 254, modulus);
    }

    private byte powerInField(byte value, int exponent, byte modulus) {
        byte result = 1;
        byte factor = value;
        int power = exponent;
        while (power > 0) {
            if ((power & 1) != 0) {
                result = multiplyInField(result, factor, modulus);
            }
            factor = multiplyInField(factor, factor, modulus);
            power >>>= 1;
        }
        return result;
    }

    private void requireIrreducible(byte modulus) {
        if (!isIrreducible(modulus)) {
            throw new ReduciblePolynomialException("The modulus is reducible over GF(2)");
        }
    }

    private BigInteger unsignedDegreeEightPolynomial(byte lowCoefficients) {
        return BigInteger.valueOf(0x100L | (lowCoefficients & 0xFFL));
    }

    private boolean isIrreduciblePolynomial(BigInteger polynomial) {
        int degree = degree(polynomial);
        if (degree <= 0) {
            return false;
        }
        if (degree == 1) {
            return true;
        }
        for (int divisorDegree = 1; divisorDegree <= degree / 2; divisorDegree++) {
            BigInteger start = ONE.shiftLeft(divisorDegree);
            BigInteger end = ONE.shiftLeft(divisorDegree + 1);
            for (BigInteger divisor = start;
                 divisor.compareTo(end) < 0;
                 divisor = divisor.add(ONE)) {
                if (polynomialRemainder(polynomial, divisor).equals(ZERO)) {
                    return false;
                }
            }
        }
        return true;
    }

    private BigInteger findIrreducibleFactor(BigInteger polynomial) {
        if (isIrreduciblePolynomial(polynomial)) {
            return polynomial;
        }
        int maximumDegree = degree(polynomial) / 2;
        for (int divisorDegree = 1; divisorDegree <= maximumDegree; divisorDegree++) {
            BigInteger start = ONE.shiftLeft(divisorDegree);
            BigInteger end = ONE.shiftLeft(divisorDegree + 1);
            for (BigInteger divisor = start;
                 divisor.compareTo(end) < 0;
                 divisor = divisor.add(ONE)) {
                if (isIrreduciblePolynomial(divisor)
                        && polynomialRemainder(polynomial, divisor).equals(ZERO)) {
                    return divisor;
                }
            }
        }
        throw new IllegalStateException("Unable to factor polynomial");
    }

    private BigInteger polynomialRemainder(BigInteger dividend, BigInteger divisor) {
        BigInteger remainder = dividend;
        int divisorDegree = degree(divisor);
        while (!remainder.equals(ZERO) && degree(remainder) >= divisorDegree) {
            remainder = remainder.xor(divisor.shiftLeft(degree(remainder) - divisorDegree));
        }
        return remainder;
    }

    private BigInteger divideExactly(BigInteger dividend, BigInteger divisor) {
        BigInteger remainder = dividend;
        BigInteger quotient = ZERO;
        int divisorDegree = degree(divisor);
        while (!remainder.equals(ZERO) && degree(remainder) >= divisorDegree) {
            int shift = degree(remainder) - divisorDegree;
            quotient = quotient.setBit(shift);
            remainder = remainder.xor(divisor.shiftLeft(shift));
        }
        if (!remainder.equals(ZERO)) {
            throw new ArithmeticException("Polynomial division is not exact");
        }
        return quotient;
    }

    private int degree(BigInteger polynomial) {
        return polynomial.bitLength() - 1;
    }
}
