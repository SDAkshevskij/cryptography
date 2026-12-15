package cryptolab2;

import java.math.BigInteger;
import java.security.SecureRandom;

public final class WienerVulnerableKeyGenerator {
    private static final BigInteger ONE = BigInteger.ONE;
    private static final BigInteger TWO = BigInteger.TWO;
    private static final BigInteger THREE = BigInteger.valueOf(3);

    private final NumberTheoryService numberTheory = new NumberTheoryService();
    private final PrimalityTest primalityTest;
    private final double minimumPrimeProbability;
    private final int primeBitLength;
    private final SecureRandom random = new SecureRandom();

    public WienerVulnerableKeyGenerator(double minimumPrimeProbability, int primeBitLength) {
        if (Double.isNaN(minimumPrimeProbability)
                || minimumPrimeProbability < 0.5
                || minimumPrimeProbability >= 1.0) {
            throw new IllegalArgumentException(
                    "minimumPrimeProbability must be in the range [0.5, 1)");
        }
        if (primeBitLength < 16) {
            throw new IllegalArgumentException("primeBitLength must be at least 16");
        }

        this.primalityTest = new MillerRabinPrimalityTest(numberTheory);
        this.minimumPrimeProbability = minimumPrimeProbability;
        this.primeBitLength = primeBitLength;
    }

    public RsaService.KeyPair generate() {
        while (true) {
            BigInteger firstPrime = generatePrime();
            BigInteger secondPrime;
            do {
                secondPrime = generatePrime();
            } while (secondPrime.equals(firstPrime));

            BigInteger modulus = firstPrime.multiply(secondPrime);
            BigInteger phi = firstPrime.subtract(ONE).multiply(secondPrime.subtract(ONE));
            BigInteger privateExponent = chooseSmallPrivateExponent(modulus, phi);
            if (privateExponent == null) {
                continue;
            }

            BigInteger publicExponent = modularInverse(privateExponent, phi);
            return new RsaService.KeyPair(
                    new RsaService.PublicKey(modulus, publicExponent),
                    new RsaService.PrivateKey(modulus, privateExponent));
        }
    }

    private BigInteger generatePrime() {
        while (true) {
            BigInteger candidate = new BigInteger(primeBitLength, random)
                    .setBit(primeBitLength - 1)
                    .setBit(0);
            if (primalityTest.isProbablyPrime(candidate, minimumPrimeProbability)) {
                return candidate;
            }
        }
    }

    private BigInteger chooseSmallPrivateExponent(BigInteger modulus, BigInteger phi) {
        BigInteger wienerLimit = ONE.shiftLeft((modulus.bitLength() - 1) / 4)
                .divide(THREE);
        for (BigInteger candidate = THREE;
             candidate.compareTo(wienerLimit) < 0;
             candidate = candidate.add(TWO)) {
            if (numberTheory.gcdEuclidean(candidate, phi).equals(ONE)) {
                return candidate;
            }
        }
        return null;
    }

    private BigInteger modularInverse(BigInteger value, BigInteger modulus) {
        ExtendedGcdResult result = numberTheory.gcdExtended(value, modulus);
        if (!result.gcd().equals(ONE)) {
            throw new IllegalArgumentException("value has no inverse for this modulus");
        }
        return result.firstCoefficient().mod(modulus);
    }
}
