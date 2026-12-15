package cryptolab4;

import java.math.BigInteger;
import java.security.SecureRandom;

public final class DiffieHellmanService {
    private static final String PRIME_HEX =
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
            + "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
            + "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
            + "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
            + "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
            + "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
            + "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
            + "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
            + "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
            + "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
            + "15728E5A8AACAA68FFFFFFFFFFFFFFFF";

    private final BigInteger modulus = new BigInteger(PRIME_HEX, 16);
    private final BigInteger generator = BigInteger.TWO;
    private final SecureRandom random = new SecureRandom();

    public BigInteger generatePrivateValue() {
        BigInteger value;
        do {
            value = new BigInteger(256, random);
        } while (value.compareTo(BigInteger.TWO) < 0);
        return value;
    }

    public BigInteger createPublicValue(BigInteger privateValue) {
        requirePositive(privateValue, "Private value");
        return modularPower(generator, privateValue, modulus);
    }

    public BigInteger createSharedSecret(BigInteger peerPublicValue,
                                         BigInteger privateValue) {
        requirePositive(privateValue, "Private value");
        if (peerPublicValue == null
                || peerPublicValue.compareTo(BigInteger.ONE) <= 0
                || peerPublicValue.compareTo(modulus.subtract(BigInteger.ONE)) >= 0) {
            throw new IllegalArgumentException("Peer public value is outside the group");
        }
        return modularPower(peerPublicValue, privateValue, modulus);
    }

    public byte[] deriveKey(BigInteger sharedSecret, int keyLength) {
        if (keyLength != 8 && keyLength != 16 && keyLength != 24 && keyLength != 32) {
            throw new IllegalArgumentException("Key length must be 8, 16, 24 or 32 bytes");
        }
        requirePositive(sharedSecret, "Shared secret");
        byte[] source = sharedSecret.toByteArray();
        int first = source.length > 1 && source[0] == 0 ? 1 : 0;
        int available = source.length - first;
        int count = Math.min(keyLength, available);
        byte[] key = new byte[keyLength];
        System.arraycopy(source, source.length - count, key, key.length - count, count);
        return key;
    }

    public BigInteger getModulus() {
        return modulus;
    }

    public BigInteger modularPower(BigInteger base, BigInteger exponent,
                                   BigInteger valueModulus) {
        if (base == null || exponent == null || valueModulus == null
                || exponent.signum() < 0 || valueModulus.signum() <= 0) {
            throw new IllegalArgumentException("Invalid modular power arguments");
        }
        BigInteger result = BigInteger.ONE.mod(valueModulus);
        BigInteger factor = base.mod(valueModulus);
        BigInteger power = exponent;
        while (power.signum() > 0) {
            if (power.testBit(0)) {
                result = result.multiply(factor).mod(valueModulus);
            }
            factor = factor.multiply(factor).mod(valueModulus);
            power = power.shiftRight(1);
        }
        return result;
    }

    private void requirePositive(BigInteger value, String name) {
        if (value == null || value.signum() <= 0) {
            throw new IllegalArgumentException(name + " must be positive");
        }
    }
}
