package cryptolab2;

import java.math.BigInteger;
import java.util.Objects;

public final class MillerRabinPrimalityTest extends AbstractProbabilisticPrimalityTest {
    private final NumberTheoryService numberTheory;

    public MillerRabinPrimalityTest() {
        this(new NumberTheoryService());
    }

    public MillerRabinPrimalityTest(NumberTheoryService numberTheory) {
        this.numberTheory = Objects.requireNonNull(numberTheory);
    }

    @Override
    protected boolean performIteration(BigInteger value, BigInteger base) {
        BigInteger oddPart = value.subtract(ONE);
        int powerOfTwo = 0;
        while (!oddPart.testBit(0)) {
            oddPart = oddPart.divide(TWO);
            powerOfTwo++;
        }

        BigInteger current = numberTheory.modularPower(base, oddPart, value);
        if (current.equals(ONE) || current.equals(value.subtract(ONE))) {
            return true;
        }

        for (int i = 1; i < powerOfTwo; i++) {
            current = numberTheory.modularPower(current, TWO, value);
            if (current.equals(value.subtract(ONE))) {
                return true;
            }
            if (current.equals(ONE)) {
                return false;
            }
        }
        return false;
    }

    @Override
    protected double maximumErrorProbability() {
        return 0.25;
    }
}
