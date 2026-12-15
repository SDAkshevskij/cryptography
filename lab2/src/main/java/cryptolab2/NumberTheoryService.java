package cryptolab2;

import java.math.BigInteger;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

public final class NumberTheoryService {
    private static final BigInteger ZERO = BigInteger.ZERO;
    private static final BigInteger ONE = BigInteger.ONE;
    private static final BigInteger TWO = BigInteger.TWO;
    private static final BigInteger THREE = BigInteger.valueOf(3);
    private static final BigInteger FOUR = BigInteger.valueOf(4);
    private static final BigInteger FIVE = BigInteger.valueOf(5);
    private static final BigInteger EIGHT = BigInteger.valueOf(8);

    public int legendreSymbol(BigInteger a, BigInteger p) {
        requireNonNull(a, "a");
        requireOddNumberGreaterThanOne(p, "p");

        BigInteger normalized = a.mod(p);
        if (normalized.equals(ZERO)) {
            return 0;
        }

        BigInteger exponent = p.subtract(ONE).divide(TWO);
        BigInteger value = modularPower(normalized, exponent, p);
        if (value.equals(ONE)) {
            return 1;
        }
        if (value.equals(p.subtract(ONE))) {
            return -1;
        }

        throw new IllegalArgumentException("p must be an odd prime");
    }

    public int jacobiSymbol(BigInteger a, BigInteger n) {
        requireNonNull(a, "a");
        requireOddNumberGreaterThanOne(n, "n");

        BigInteger currentA = a.mod(n);
        BigInteger currentN = n;
        int result = 1;

        while (!currentA.equals(ZERO)) {
            while (!currentA.testBit(0)) {
                currentA = currentA.divide(TWO);
                BigInteger remainder = currentN.mod(EIGHT);
                if (remainder.equals(THREE) || remainder.equals(FIVE)) {
                    result = -result;
                }
            }

            BigInteger temporary = currentA;
            currentA = currentN;
            currentN = temporary;

            if (currentA.mod(FOUR).equals(THREE)
                    && currentN.mod(FOUR).equals(THREE)) {
                result = -result;
            }

            currentA = currentA.mod(currentN);
        }

        return currentN.equals(ONE) ? result : 0;
    }

    public BigInteger gcdEuclidean(BigInteger first, BigInteger second) {
        requireNonNull(first, "first");
        requireNonNull(second, "second");

        BigInteger a = first.abs();
        BigInteger b = second.abs();
        while (!b.equals(ZERO)) {
            BigInteger remainder = a.mod(b);
            a = b;
            b = remainder;
        }
        return a;
    }

    public ExtendedGcdResult gcdExtended(BigInteger first, BigInteger second) {
        requireNonNull(first, "first");
        requireNonNull(second, "second");

        BigInteger oldR = first.abs();
        BigInteger r = second.abs();
        BigInteger oldS = ONE;
        BigInteger s = ZERO;
        BigInteger oldT = ZERO;
        BigInteger t = ONE;

        while (!r.equals(ZERO)) {
            BigInteger quotient = oldR.divide(r);

            BigInteger nextR = oldR.subtract(quotient.multiply(r));
            oldR = r;
            r = nextR;

            BigInteger nextS = oldS.subtract(quotient.multiply(s));
            oldS = s;
            s = nextS;

            BigInteger nextT = oldT.subtract(quotient.multiply(t));
            oldT = t;
            t = nextT;
        }

        if (first.signum() < 0) {
            oldS = oldS.negate();
        }
        if (second.signum() < 0) {
            oldT = oldT.negate();
        }

        return new ExtendedGcdResult(oldR, oldS, oldT);
    }

    public BigInteger gcdBinary(BigInteger first, BigInteger second) {
        requireNonNull(first, "first");
        requireNonNull(second, "second");

        BigInteger a = first.abs();
        BigInteger b = second.abs();
        if (a.equals(ZERO)) {
            return b;
        }
        if (b.equals(ZERO)) {
            return a;
        }

        int commonPowerOfTwo = 0;
        while (!a.testBit(0) && !b.testBit(0)) {
            a = a.shiftRight(1);
            b = b.shiftRight(1);
            commonPowerOfTwo++;
        }

        while (!a.testBit(0)) {
            a = a.shiftRight(1);
        }

        do {
            while (!b.testBit(0)) {
                b = b.shiftRight(1);
            }

            if (a.compareTo(b) > 0) {
                BigInteger temporary = a;
                a = b;
                b = temporary;
            }
            b = b.subtract(a);
        } while (!b.equals(ZERO));

        return a.shiftLeft(commonPowerOfTwo);
    }

    public BigInteger modularPower(BigInteger base, BigInteger exponent, BigInteger modulus) {
        requireNonNull(base, "base");
        requireNonNull(exponent, "exponent");
        requireNonNull(modulus, "modulus");
        if (exponent.signum() < 0) {
            throw new IllegalArgumentException("exponent must be non-negative");
        }
        if (modulus.signum() <= 0) {
            throw new IllegalArgumentException("modulus must be positive");
        }

        BigInteger result = ONE.mod(modulus);
        BigInteger factor = base.mod(modulus);
        BigInteger remainingExponent = exponent;

        while (!remainingExponent.equals(ZERO)) {
            if (remainingExponent.testBit(0)) {
                result = result.multiply(factor).mod(modulus);
            }
            factor = factor.multiply(factor).mod(modulus);
            remainingExponent = remainingExponent.shiftRight(1);
        }
        return result;
    }

    public BigInteger eulerPhiByDefinition(BigInteger n) {
        requirePositive(n, "n");

        BigInteger result = ZERO;
        for (BigInteger candidate = ONE;
             candidate.compareTo(n) <= 0;
             candidate = candidate.add(ONE)) {
            if (gcdEuclidean(candidate, n).equals(ONE)) {
                result = result.add(ONE);
            }
        }
        return result;
    }

    public BigInteger eulerPhiByFactorization(BigInteger n) {
        requirePositive(n, "n");

        BigInteger result = n;
        for (BigInteger prime : factorize(n).keySet()) {
            result = result.divide(prime).multiply(prime.subtract(ONE));
        }
        return result;
    }

    public BigInteger eulerPhiByFourier(BigInteger n) {
        requirePositive(n, "n");
        int integerN;
        try {
            integerN = n.intValueExact();
        } catch (ArithmeticException exception) {
            throw new IllegalArgumentException(
                    "the Fourier method requires n to fit in a positive int", exception);
        }

        double sum = 0.0;
        double correction = 0.0;
        for (long k = 1; k <= integerN; k++) {
            double angle = 2.0 * Math.PI * k / integerN;
            double term = gcdEuclidean(BigInteger.valueOf(k), n).doubleValue()
                    * Math.cos(angle);
            double correctedTerm = term - correction;
            double nextSum = sum + correctedTerm;
            correction = (nextSum - sum) - correctedTerm;
            sum = nextSum;
        }
        return BigInteger.valueOf(Math.round(sum));
    }

    public BigInteger carmichaelFunction(BigInteger n) {
        requirePositive(n, "n");
        if (n.equals(ONE)) {
            return ONE;
        }

        BigInteger result = ONE;
        for (Map.Entry<BigInteger, Integer> factor : factorize(n).entrySet()) {
            BigInteger prime = factor.getKey();
            int power = factor.getValue();
            BigInteger component;

            if (prime.equals(TWO) && power >= 3) {
                component = integerPower(TWO, power - 2);
            } else {
                component = integerPower(prime, power - 1).multiply(prime.subtract(ONE));
            }
            result = leastCommonMultiple(result, component);
        }
        return result;
    }

    private Map<BigInteger, Integer> factorize(BigInteger n) {
        Map<BigInteger, Integer> factors = new LinkedHashMap<>();
        BigInteger remainder = n;
        BigInteger divisor = TWO;

        while (divisor.multiply(divisor).compareTo(remainder) <= 0) {
            int power = 0;
            while (remainder.mod(divisor).equals(ZERO)) {
                remainder = remainder.divide(divisor);
                power++;
            }
            if (power > 0) {
                factors.put(divisor, power);
            }
            divisor = divisor.equals(TWO) ? THREE : divisor.add(TWO);
        }

        if (remainder.compareTo(ONE) > 0) {
            factors.merge(remainder, 1, Integer::sum);
        }
        return factors;
    }

    private BigInteger integerPower(BigInteger base, int exponent) {
        BigInteger result = ONE;
        for (int i = 0; i < exponent; i++) {
            result = result.multiply(base);
        }
        return result;
    }

    private BigInteger leastCommonMultiple(BigInteger first, BigInteger second) {
        if (first.equals(ZERO) || second.equals(ZERO)) {
            return ZERO;
        }
        return first.divide(gcdEuclidean(first, second)).multiply(second).abs();
    }

    private void requireOddNumberGreaterThanOne(BigInteger value, String name) {
        requireNonNull(value, name);
        if (value.compareTo(ONE) <= 0 || !value.testBit(0)) {
            throw new IllegalArgumentException(name + " must be odd and greater than one");
        }
    }

    private void requirePositive(BigInteger value, String name) {
        requireNonNull(value, name);
        if (value.signum() <= 0) {
            throw new IllegalArgumentException(name + " must be positive");
        }
    }

    private void requireNonNull(BigInteger value, String name) {
        Objects.requireNonNull(value, name + " must not be null");
    }
}
