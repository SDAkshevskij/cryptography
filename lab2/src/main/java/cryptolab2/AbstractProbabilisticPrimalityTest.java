package cryptolab2;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Objects;

public abstract class AbstractProbabilisticPrimalityTest implements PrimalityTest {
    protected static final BigInteger ONE = BigInteger.ONE;
    protected static final BigInteger TWO = BigInteger.TWO;

    private static final BigInteger THREE = BigInteger.valueOf(3);
    private final SecureRandom random = new SecureRandom();

    @Override
    public final boolean isProbablyPrime(BigInteger value, double minimumProbability) {
        Objects.requireNonNull(value, "value must not be null");
        validateProbability(minimumProbability);

        if (value.compareTo(TWO) < 0) {
            return false;
        }
        if (value.equals(TWO) || value.equals(THREE)) {
            return true;
        }
        if (!value.testBit(0)) {
            return false;
        }

        int iterations = calculateIterationCount(minimumProbability);
        for (int i = 0; i < iterations; i++) {
            BigInteger base = randomBase(value);
            if (!performIteration(value, base)) {
                return false;
            }
        }
        return true;
    }

    protected abstract boolean performIteration(BigInteger value, BigInteger base);

    protected abstract double maximumErrorProbability();

    protected final int calculateIterationCount(double minimumProbability) {
        validateProbability(minimumProbability);

        double allowedError = 1.0 - minimumProbability;
        double currentError = 1.0;
        double iterationError = maximumErrorProbability();
        if (!(iterationError > 0.0 && iterationError < 1.0)) {
            throw new IllegalStateException("iteration error probability must be in (0, 1)");
        }

        int iterations = 0;
        while (currentError > allowedError) {
            currentError *= iterationError;
            iterations++;
        }
        return iterations;
    }

    private BigInteger randomBase(BigInteger value) {
        BigInteger rangeSize = value.subtract(THREE);
        BigInteger offset;
        do {
            offset = new BigInteger(rangeSize.bitLength(), random);
        } while (offset.compareTo(rangeSize) >= 0);
        return offset.add(TWO);
    }

    private void validateProbability(double minimumProbability) {
        if (Double.isNaN(minimumProbability)
                || minimumProbability < 0.5
                || minimumProbability >= 1.0) {
            throw new IllegalArgumentException(
                    "minimumProbability must be in the range [0.5, 1)");
        }
    }
}
