package cryptolab2;

import java.math.BigInteger;
import java.util.Objects;

public final class FermatPrimalityTest extends AbstractProbabilisticPrimalityTest {
    private final NumberTheoryService numberTheory;

    public FermatPrimalityTest() {
        this(new NumberTheoryService());
    }

    public FermatPrimalityTest(NumberTheoryService numberTheory) {
        this.numberTheory = Objects.requireNonNull(numberTheory);
    }

    @Override
    protected boolean performIteration(BigInteger value, BigInteger base) {
        if (!numberTheory.gcdEuclidean(base, value).equals(ONE)) {
            return false;
        }
        return numberTheory.modularPower(base, value.subtract(ONE), value).equals(ONE);
    }

    @Override
    protected double maximumErrorProbability() {
        return 0.5;
    }
}
