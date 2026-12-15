package cryptolab2;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

public final class RsaService {
    private static final BigInteger ONE = BigInteger.ONE;
    private static final BigInteger TWO = BigInteger.TWO;
    private static final BigInteger DEFAULT_PUBLIC_EXPONENT = BigInteger.valueOf(65_537);

    public enum PrimalityTestType {
        FERMAT,
        SOLOVAY_STRASSEN,
        MILLER_RABIN
    }

    public record PublicKey(BigInteger modulus, BigInteger exponent) {
        public PublicKey {
            requirePositive(modulus, "modulus");
            requirePositive(exponent, "exponent");
        }
    }

    public record PrivateKey(BigInteger modulus, BigInteger exponent) {
        public PrivateKey {
            requirePositive(modulus, "modulus");
            requirePositive(exponent, "exponent");
        }
    }

    public record KeyPair(PublicKey publicKey, PrivateKey privateKey) {
        public KeyPair {
            Objects.requireNonNull(publicKey, "publicKey must not be null");
            Objects.requireNonNull(privateKey, "privateKey must not be null");
            if (!publicKey.modulus().equals(privateKey.modulus())) {
                throw new IllegalArgumentException("public and private moduli must be equal");
            }
        }
    }

    public record EncryptedData(
            List<BigInteger> blocks,
            int originalLength,
            BigInteger modulus) {
        public EncryptedData {
            Objects.requireNonNull(blocks, "blocks must not be null");
            requirePositive(modulus, "modulus");
            if (originalLength < 0) {
                throw new IllegalArgumentException("originalLength must be non-negative");
            }
            blocks = List.copyOf(blocks);
        }
    }

    private final NumberTheoryService numberTheory = new NumberTheoryService();
    private final KeyGenerator keyGenerator;
    private KeyPair keyPair;

    public RsaService(
            PrimalityTestType primalityTestType,
            double minimumPrimeProbability,
            int primeBitLength) {
        keyGenerator = new KeyGenerator(
                primalityTestType, minimumPrimeProbability, primeBitLength);
        generateNewKeyPair();
    }

    public KeyPair generateNewKeyPair() {
        keyPair = keyGenerator.generate();
        return keyPair;
    }

    public KeyPair getKeyPair() {
        return keyPair;
    }

    public KeyGenerator getKeyGenerator() {
        return keyGenerator;
    }

    public EncryptedData encrypt(byte[] data) {
        Objects.requireNonNull(data, "data must not be null");
        PublicKey key = keyPair.publicKey();
        int plainBlockSize = plainBlockSize(key.modulus());
        List<BigInteger> encryptedBlocks = new ArrayList<>();

        for (int offset = 0; offset < data.length; offset += plainBlockSize) {
            int end = Math.min(offset + plainBlockSize, data.length);
            byte[] block = Arrays.copyOfRange(data, offset, end);
            BigInteger message = new BigInteger(1, block);
            encryptedBlocks.add(numberTheory.modularPower(
                    message, key.exponent(), key.modulus()));
        }

        return new EncryptedData(encryptedBlocks, data.length, key.modulus());
    }

    public byte[] decrypt(EncryptedData encryptedData) {
        Objects.requireNonNull(encryptedData, "encryptedData must not be null");
        PrivateKey key = keyPair.privateKey();
        if (!encryptedData.modulus().equals(key.modulus())) {
            throw new IllegalArgumentException("ciphertext was created for another key pair");
        }

        int plainBlockSize = plainBlockSize(key.modulus());
        long expectedBlockCount = encryptedData.originalLength() == 0
                ? 0
                : ((long) encryptedData.originalLength() + plainBlockSize - 1) / plainBlockSize;
        if (encryptedData.blocks().size() != expectedBlockCount) {
            throw new IllegalArgumentException("ciphertext block count does not match data length");
        }

        byte[] result = new byte[encryptedData.originalLength()];
        int outputOffset = 0;
        for (BigInteger encryptedBlock : encryptedData.blocks()) {
            validateEncryptedBlock(encryptedBlock, key.modulus());
            BigInteger message = numberTheory.modularPower(
                    encryptedBlock, key.exponent(), key.modulus());
            int restoredLength = Math.min(plainBlockSize, result.length - outputOffset);
            byte[] restoredBlock = toFixedLengthUnsignedBytes(message, restoredLength);
            System.arraycopy(restoredBlock, 0, result, outputOffset, restoredLength);
            outputOffset += restoredLength;
        }
        return result;
    }

    private int plainBlockSize(BigInteger modulus) {
        int size = (modulus.bitLength() - 1) / 8;
        if (size < 1) {
            throw new IllegalStateException("RSA modulus is too small for byte encryption");
        }
        return size;
    }

    private void validateEncryptedBlock(BigInteger block, BigInteger modulus) {
        Objects.requireNonNull(block, "encrypted block must not be null");
        if (block.signum() < 0 || block.compareTo(modulus) >= 0) {
            throw new IllegalArgumentException("every encrypted block must be in [0, modulus)");
        }
    }

    private byte[] toFixedLengthUnsignedBytes(BigInteger value, int length) {
        byte[] bytes = value.toByteArray();
        int sourceOffset = bytes.length > 1 && bytes[0] == 0 ? 1 : 0;
        int valueLength = bytes.length - sourceOffset;
        if (valueLength > length) {
            throw new IllegalArgumentException("decrypted block does not fit its expected length");
        }

        byte[] result = new byte[length];
        System.arraycopy(bytes, sourceOffset, result, length - valueLength, valueLength);
        return result;
    }

    private static void requirePositive(BigInteger value, String name) {
        Objects.requireNonNull(value, name + " must not be null");
        if (value.signum() <= 0) {
            throw new IllegalArgumentException(name + " must be positive");
        }
    }

    public final class KeyGenerator {
        private final PrimalityTest primalityTest;
        private final double minimumPrimeProbability;
        private final int primeBitLength;
        private final SecureRandom random = new SecureRandom();

        public KeyGenerator(
                PrimalityTestType primalityTestType,
                double minimumPrimeProbability,
                int primeBitLength) {
            Objects.requireNonNull(primalityTestType, "primalityTestType must not be null");
            if (Double.isNaN(minimumPrimeProbability)
                    || minimumPrimeProbability < 0.5
                    || minimumPrimeProbability >= 1.0) {
                throw new IllegalArgumentException(
                        "minimumPrimeProbability must be in the range [0.5, 1)");
            }
            if (primeBitLength < 16) {
                throw new IllegalArgumentException("primeBitLength must be at least 16");
            }

            this.primalityTest = createPrimalityTest(primalityTestType);
            this.minimumPrimeProbability = minimumPrimeProbability;
            this.primeBitLength = primeBitLength;
        }

        public KeyPair generate() {
            while (true) {
                BigInteger firstPrime = generatePrime();
                BigInteger secondPrime = generateDistantPrime(firstPrime);
                BigInteger modulus = firstPrime.multiply(secondPrime);
                BigInteger phi = firstPrime.subtract(ONE).multiply(secondPrime.subtract(ONE));
                BigInteger publicExponent = choosePublicExponent(phi);
                BigInteger privateExponent = modularInverse(publicExponent, phi);

                if (!isSafeFromWienerAttack(privateExponent, modulus)) {
                    continue;
                }

                return new KeyPair(
                        new PublicKey(modulus, publicExponent),
                        new PrivateKey(modulus, privateExponent));
            }
        }

        public double getMinimumPrimeProbability() {
            return minimumPrimeProbability;
        }

        public int getPrimeBitLength() {
            return primeBitLength;
        }

        private PrimalityTest createPrimalityTest(PrimalityTestType type) {
            return switch (type) {
                case FERMAT -> new FermatPrimalityTest(numberTheory);
                case SOLOVAY_STRASSEN -> new SolovayStrassenPrimalityTest(numberTheory);
                case MILLER_RABIN -> new MillerRabinPrimalityTest(numberTheory);
            };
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

        private BigInteger generateDistantPrime(BigInteger firstPrime) {
            BigInteger minimumDifference = ONE.shiftLeft(primeBitLength - 2);
            while (true) {
                BigInteger secondPrime = generatePrime();
                if (firstPrime.subtract(secondPrime).abs().compareTo(minimumDifference) >= 0) {
                    return secondPrime;
                }
            }
        }

        private BigInteger choosePublicExponent(BigInteger phi) {
            if (DEFAULT_PUBLIC_EXPONENT.compareTo(phi) < 0
                    && numberTheory.gcdEuclidean(DEFAULT_PUBLIC_EXPONENT, phi).equals(ONE)) {
                return DEFAULT_PUBLIC_EXPONENT;
            }

            BigInteger exponent = BigInteger.valueOf(3);
            while (!numberTheory.gcdEuclidean(exponent, phi).equals(ONE)) {
                exponent = exponent.add(TWO);
            }
            return exponent;
        }

        private BigInteger modularInverse(BigInteger value, BigInteger modulus) {
            ExtendedGcdResult result = numberTheory.gcdExtended(value, modulus);
            if (!result.gcd().equals(ONE)) {
                throw new IllegalArgumentException("value has no inverse for this modulus");
            }
            return result.firstCoefficient().mod(modulus);
        }

        private boolean isSafeFromWienerAttack(BigInteger privateExponent, BigInteger modulus) {
            BigInteger conservativeLimit = ONE.shiftLeft((modulus.bitLength() + 3) / 4);
            return privateExponent.compareTo(conservativeLimit) > 0;
        }
    }
}
