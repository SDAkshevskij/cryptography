package coursework;

import java.io.IOException;
import java.math.BigInteger;
import java.security.SecureRandom;

final class DiffieHellman {
    // RFC 7919, A.2. Группа ffdhe3072, g = 2.
    private static final BigInteger P = new BigInteger("""
        FFFFFFFF FFFFFFFF ADF85458 A2BB4A9A AFDC5620 273D3CF1
        D8B9C583 CE2D3695 A9E13641 146433FB CC939DCE 249B3EF9
        7D2FE363 630C75D8 F681B202 AEC4617A D3DF1ED5 D5FD6561
        2433F51F 5F066ED0 85636555 3DED1AF3 B557135E 7F57C935
        984F0C70 E0E68B77 E2A689DA F3EFE872 1DF158A1 36ADE735
        30ACCA4F 483A797A BC0AB182 B324FB61 D108A94B B2C8E3FB
        B96ADAB7 60D7F468 1D4F42A3 DE394DF4 AE56EDE7 6372BB19
        0B07A7C8 EE0A6D70 9E02FCE1 CDF7E2EC C03404CD 28342F61
        9172FE9C E98583FF 8E4F1232 EEF28183 C3FE3B1B 4C6FAD73
        3BB5FCBC 2EC22005 C58EF183 7D1683B2 C6F34A26 C1B2EFFA
        886B4238 611FCFDC DE355B3B 6519035B BC34F4DE F99C0238
        61B46FC9 D6E6C907 7AD91D26 91F7F7EE 598CB0FA C186D91C
        AEFE1309 85139270 B4130C93 BC437944 F4FD4452 E2D74DD3
        64F2E21E 71F54BFF 5CAE82AB 9C9DF69E E86D2BC5 22363A0D
        ABC52197 9B0DEADA 1DBF9A42 D5C4484E 0ABCD06B FA53DDEF
        3C1B20EE 3FD59D7C 25E41D2B 66C62E37 FFFFFFFF FFFFFFFF
        """.replaceAll("\\s", ""), 16);
    static final int SIZE = 384;
    static final int PRIVATE_SIZE = 40;
    private final BigInteger secret;

    DiffieHellman() {
        secret = new BigInteger(320, new SecureRandom()).setBit(319);
    }

    DiffieHellman(byte[] bytes) {
        secret = new BigInteger(1, bytes);
    }

    byte[] privateKey() {
        byte[] bytes = secret.toByteArray();
        return java.util.Arrays.copyOfRange(bytes, bytes.length - PRIVATE_SIZE, bytes.length);
    }

    byte[] publicKey() {
        return encode(BigInteger.TWO.modPow(secret, P));
    }

    byte[] sharedSecret(byte[] peer) throws IOException {
        BigInteger y = new BigInteger(1, peer);
        if (peer.length != SIZE || y.compareTo(BigInteger.ONE) <= 0 || y.compareTo(P) >= 0
                || !y.modPow(P.shiftRight(1), P).equals(BigInteger.ONE))
            throw new IOException("Недопустимый открытый ключ DH");
        return encode(y.modPow(secret, P));
    }

    private static byte[] encode(BigInteger number) {
        byte[] bytes = number.toByteArray();
        byte[] result = new byte[SIZE];
        int n = Math.min(SIZE, bytes.length);
        System.arraycopy(bytes, bytes.length - n, result, SIZE - n, n);
        return result;
    }
}
