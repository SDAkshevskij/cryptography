package cryptolab2;

import java.math.BigInteger;

public record ExtendedGcdResult(
        BigInteger gcd,
        BigInteger firstCoefficient,
        BigInteger secondCoefficient) {
}
