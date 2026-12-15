package cryptolab2;

import java.math.BigInteger;

public interface PrimalityTest {
    boolean isProbablyPrime(BigInteger value, double minimumProbability);
}
