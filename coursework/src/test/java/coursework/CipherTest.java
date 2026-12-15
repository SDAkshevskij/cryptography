package coursework;

import java.util.Arrays;
import java.util.HexFormat;

public class CipherTest {
    private static final HexFormat HEX = HexFormat.of();

    public static void main(String[] args) {
        // RFC 3713, приложение A.
        String plain = "0123456789abcdeffedcba9876543210";
        check(new Camellia(), plain, plain, "67673138549669730857065648eabe43");
        check(new Camellia(), plain + "0011223344556677", plain, "b4993401b3e996f84ee5cee7d79b09b9");
        check(new Camellia(), plain + "00112233445566778899aabbccddeeff", plain, "9acc237dff16d76c20ef7c919e3a7509");

        // MAGENTA, AES Round 1, ecb_vk.txt, I=1.
        String zero = "00".repeat(16);
        check(new Magenta(), "80" + "00".repeat(15), zero, "d923ff2b95212ca5581693f71137aafa");
        check(new Magenta(), "80" + "00".repeat(23), zero, "588ebee01ddf366998f50d3ff58beaec");
        check(new Magenta(), "80" + "00".repeat(31), zero, "9a199e39c2df1f1c17cea243f8e5147e");
        System.out.println("Camellia и MAGENTA: все 6 контрольных примеров пройдены");
    }

    private static void check(ISymmetricCipher cipher, String key, String plain, String expected) {
        cipher.setKey(HEX.parseHex(key));
        byte[] block = HEX.parseHex(plain);
        byte[] encrypted = cipher.encryptBlock(block);
        if (!HEX.formatHex(encrypted).equals(expected) || !Arrays.equals(cipher.decryptBlock(encrypted), block))
            throw new AssertionError(cipher.getClass().getSimpleName() + " " + HEX.formatHex(encrypted));
    }
}
