package cryptolab2;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

public final class WienerAttackService {
    private static final BigInteger ZERO = BigInteger.ZERO;
    private static final BigInteger ONE = BigInteger.ONE;
    private static final BigInteger TWO = BigInteger.TWO;
    private static final BigInteger FOUR = BigInteger.valueOf(4);

    public record Convergent(BigInteger numerator, BigInteger denominator) {
        public Convergent {
            Objects.requireNonNull(numerator, "numerator must not be null");
            Objects.requireNonNull(denominator, "denominator must not be null");
            if (denominator.signum() <= 0) {
                throw new IllegalArgumentException("denominator must be positive");
            }
        }
    }

    public record AttackResult(
            BigInteger privateExponent,
            BigInteger eulerPhi,
            List<Convergent> convergents) {
        public AttackResult {
            Objects.requireNonNull(privateExponent, "privateExponent must not be null");
            Objects.requireNonNull(eulerPhi, "eulerPhi must not be null");
            Objects.requireNonNull(convergents, "convergents must not be null");
            convergents = List.copyOf(convergents);
        }
    }

    public AttackResult attack(RsaService.PublicKey publicKey) {
        Objects.requireNonNull(publicKey, "publicKey must not be null");
        BigInteger modulus = publicKey.modulus();
        BigInteger publicExponent = publicKey.exponent();
        if (publicExponent.compareTo(ONE) <= 0 || publicExponent.compareTo(modulus) >= 0) {
            throw new IllegalArgumentException("public exponent must be in the range (1, n)");
        }

        List<Convergent> convergents = new ArrayList<>();
        BigInteger fractionNumerator = publicExponent;
        BigInteger fractionDenominator = modulus;

        BigInteger previousPreviousNumerator = ZERO;
        BigInteger previousNumerator = ONE;
        BigInteger previousPreviousDenominator = ONE;
        BigInteger previousDenominator = ZERO;

        while (!fractionDenominator.equals(ZERO)) {
            BigInteger coefficient = fractionNumerator.divide(fractionDenominator);
            BigInteger numerator = coefficient.multiply(previousNumerator)
                    .add(previousPreviousNumerator);
            BigInteger denominator = coefficient.multiply(previousDenominator)
                    .add(previousPreviousDenominator);

            Convergent convergent = new Convergent(numerator, denominator);
            convergents.add(convergent);

            BigInteger phi = tryFindEulerPhi(
                    modulus, publicExponent, numerator, denominator);
            if (phi != null) {
                return new AttackResult(denominator, phi, convergents);
            }

            previousPreviousNumerator = previousNumerator;
            previousNumerator = numerator;
            previousPreviousDenominator = previousDenominator;
            previousDenominator = denominator;

            BigInteger remainder = fractionNumerator.mod(fractionDenominator);
            fractionNumerator = fractionDenominator;
            fractionDenominator = remainder;
        }

        throw new IllegalArgumentException("the public key is not vulnerable to Wiener's attack");
    }

    private BigInteger tryFindEulerPhi(
            BigInteger modulus,
            BigInteger publicExponent,
            BigInteger possibleK,
            BigInteger possiblePrivateExponent) {
        if (possibleK.equals(ZERO)) {
            return null;
        }

        BigInteger expression = publicExponent.multiply(possiblePrivateExponent).subtract(ONE);
        if (!expression.mod(possibleK).equals(ZERO)) {
            return null;
        }

        BigInteger possiblePhi = expression.divide(possibleK);
        BigInteger sumOfPrimes = modulus.subtract(possiblePhi).add(ONE);
        BigInteger discriminant = sumOfPrimes.multiply(sumOfPrimes)
                .subtract(FOUR.multiply(modulus));
        if (discriminant.signum() < 0) {
            return null;
        }

        BigInteger squareRoot = integerSquareRoot(discriminant);
        if (!squareRoot.multiply(squareRoot).equals(discriminant)) {
            return null;
        }
        if (!sumOfPrimes.add(squareRoot).mod(TWO).equals(ZERO)) {
            return null;
        }

        BigInteger firstPrime = sumOfPrimes.add(squareRoot).divide(TWO);
        BigInteger secondPrime = sumOfPrimes.subtract(squareRoot).divide(TWO);
        if (firstPrime.compareTo(ONE) <= 0 || secondPrime.compareTo(ONE) <= 0) {
            return null;
        }
        return firstPrime.multiply(secondPrime).equals(modulus) ? possiblePhi : null;
    }

    private BigInteger integerSquareRoot(BigInteger value) {
        if (value.equals(ZERO)) {
            return ZERO;
        }

        BigInteger current = ONE.shiftLeft((value.bitLength() + 1) / 2);
        while (true) {
            BigInteger next = current.add(value.divide(current)).divide(TWO);
            if (next.compareTo(current) >= 0) {
                return current;
            }
            current = next;
        }
    }
}
