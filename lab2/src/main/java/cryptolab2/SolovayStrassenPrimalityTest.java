package cryptolab2;

import java.math.BigInteger;
import java.util.Objects;

public final class SolovayStrassenPrimalityTest extends AbstractProbabilisticPrimalityTest {
    private final NumberTheoryService numberTheory;

    public SolovayStrassenPrimalityTest() {
        this(new NumberTheoryService());
    }

    public SolovayStrassenPrimalityTest(NumberTheoryService numberTheory) {
        this.numberTheory = Objects.requireNonNull(numberTheory);
    }

    @Override
    protected boolean performIteration(BigInteger value, BigInteger base) {
        if (!numberTheory.gcdEuclidean(base, value).equals(ONE)) {
            return false;
        }

        int jacobi = numberTheory.jacobiSymbol(base, value);
        BigInteger expected = jacobi == -1 ? value.subtract(ONE) : BigInteger.valueOf(jacobi);
        BigInteger actual = numberTheory.modularPower(
                base, value.subtract(ONE).divide(TWO), value);
        return actual.equals(expected);
    }

    @Override
    protected double maximumErrorProbability() {
        return 0.5;
    }
}
