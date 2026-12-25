package coursework;

import java.io.IOException;
import java.util.Arrays;
import static java.nio.charset.StandardCharsets.UTF_8;
import java.util.HexFormat;

public class CipherTest {
    private static final HexFormat HEX = HexFormat.of();

    public static void main(String[] args) throws IOException {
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

        expect(Sha256.hash("abc".getBytes(UTF_8)),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        expect(Sha256.hash("a".repeat(56).getBytes(UTF_8)),
                "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a");
        expect(Hmac.tag(HEX.parseHex("0b".repeat(20)), "Hi There".getBytes(UTF_8)),
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
        expect(Hmac.pbkdf2("password".getBytes(UTF_8), "salt".getBytes(UTF_8), 4096),
                "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a");
        // Первый блок HKDF из RFC 5869, приложение A.1.
        byte[] prk = Hmac.tag(HEX.parseHex("000102030405060708090a0b0c"), HEX.parseHex("0b".repeat(22)));
        expect(FileCrypto.expand(prk, HEX.parseHex("f0f1f2f3f4f5f6f7f8f9")),
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf");
        // RFC 4231, пример 6: ключ длиннее блока SHA-256.
        expect(Hmac.tag(HEX.parseHex("aa".repeat(131)),
                "Test Using Larger Than Block-Size Key - Hash Key First".getBytes(UTF_8)),
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
        checkDh();
        checkBlocks(new Camellia());
        checkBlocks(new Magenta());
        System.out.println("SHA-256, HMAC, PBKDF2, HKDF и Диффи — Хеллман: проверки пройдены");
    }

    private static void expect(byte[] actual, String expected) {
        if (!HEX.formatHex(actual).equals(expected)) throw new AssertionError(HEX.formatHex(actual));
    }

    private static void checkBlocks(ISymmetricCipher cipher) {
        if (cipher.getBlockSize() != 16) throw new AssertionError("Размер блока");
        cipher.setKey(new byte[16]);
        try {
            cipher.newInstance().encryptBlock(new byte[16]);
            throw new AssertionError("Новый экземпляр не должен иметь ключ");
        } catch (IllegalStateException expected) {}
        for (Runnable invalid : new Runnable[]{
                () -> cipher.setKey(new byte[17]),
                () -> cipher.encryptBlock(new byte[15]),
                () -> cipher.decryptBlock(new byte[17])}) {
            try {
                invalid.run();
                throw new AssertionError("Принята неверная длина ключа или блока");
            } catch (IllegalArgumentException expected) {}
        }

        // Для нулевого текста гамма равна шифрованию счётчика. После FF…FF идёт 00…00.
        byte[] iv = HEX.parseHex("ff".repeat(16));
        byte[] first = cipher.encryptBlock(iv);
        byte[] second = cipher.encryptBlock(new byte[16]);
        byte[] data = new byte[17];
        FileCrypto.ctr(cipher, iv, data, data.length);
        if (!Arrays.equals(first, Arrays.copyOf(data, 16)) || data[16] != second[0])
            throw new AssertionError("Переполнение счётчика CTR");
        expect(iv, "00".repeat(15) + "01");
    }

    private static void checkDh() throws IOException {
        var alice = new DiffieHellman();
        var bob = new DiffieHellman();
        byte[] a = alice.publicKey(), b = bob.publicKey();
        if (Arrays.equals(a, b) || !Arrays.equals(alice.sharedSecret(b), bob.sharedSecret(a)))
            throw new AssertionError("Ошибка обмена DH");
        byte[] generator = new byte[DiffieHellman.SIZE];
        generator[generator.length - 1] = 2;
        if (!Arrays.equals(alice.sharedSecret(generator), a)) throw new AssertionError("Неверный генератор");
        for (int value : new int[]{0, 1}) {
            generator[generator.length - 1] = (byte)value;
            try {
                alice.sharedSecret(generator);
                throw new AssertionError("Принят недопустимый ключ DH");
            } catch (IOException expected) {
                // Значения 0 и 1 отвергнуты.
            }
        }
    }

    private static void check(ISymmetricCipher cipher, String key, String plain, String expected) {
        cipher.setKey(HEX.parseHex(key));
        byte[] block = HEX.parseHex(plain);
        byte[] encrypted = cipher.encryptBlock(block);
        if (!HEX.formatHex(encrypted).equals(expected) || !Arrays.equals(cipher.decryptBlock(encrypted), block))
            throw new AssertionError(cipher.getClass().getSimpleName() + " " + HEX.formatHex(encrypted));
    }
}
