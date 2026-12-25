package coursework;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;

import static java.nio.charset.StandardCharsets.UTF_8;

// На клиенте остаются только соль, открытый ключ и защищённая копия закрытого ключа.
record Account(String login, byte[] salt, byte[] publicKey, byte[] sealed) {
    static final HexFormat HEX = HexFormat.of();
    static final int SEALED_SIZE = 16 + DiffieHellman.PRIVATE_SIZE + 32;

    static byte[] random(int size) {
        byte[] bytes = new byte[size];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }

    static byte[] derive(String password, byte[] salt) throws IOException {
        if (password.isBlank() || password.getBytes(UTF_8).length > 1024)
            throw new IOException("Введите пароль длиной до 1024 байт");
        return Hmac.pbkdf2(password.getBytes(UTF_8), salt, 600_000);
    }

    static String proof(byte[] root) {
        return HEX.formatHex(Hmac.tag(root, "login".getBytes(UTF_8)));
    }

    static String create(String login, String password, DiffieHellman pair) throws IOException {
        byte[] salt = random(16);
        byte[] root = derive(password, salt);
        byte[] iv = random(16);
        byte[] secret = pair.privateKey();
        protect(root, iv, secret);
        byte[] a = pair.publicKey();
        byte[] tag = signature(root, login, a, iv, secret);
        String auth = proof(root);
        Arrays.fill(root, (byte)0);
        return HEX.formatHex(salt) + "\n" + auth + "\n" + HEX.formatHex(a) + "\n"
                + HEX.formatHex(iv) + HEX.formatHex(secret) + HEX.formatHex(tag);
    }

    private static byte[] signature(byte[] root, String login, byte[] a, byte[] iv, byte[] encrypted) {
        return Hmac.tag(Hmac.tag(root, "check".getBytes(UTF_8)), login.getBytes(UTF_8), a, iv, encrypted);
    }

    private static void protect(byte[] root, byte[] iv, byte[] secret) {
        var cipher = new Camellia();
        cipher.setKey(Hmac.tag(root, "wrap".getBytes(UTF_8)));
        FileCrypto.ctr(cipher, iv.clone(), secret, secret.length);
    }

    // При входе достаточно проверить HMAC. Для скачивания восстанавливаем a и сверяем A = 2^a mod p.
    DiffieHellman verify(byte[] root, boolean unlock) throws IOException {
        if (publicKey.length != DiffieHellman.SIZE || sealed.length != SEALED_SIZE)
            throw new IOException("Повреждена запись ключа");
        byte[] iv = new byte[16], secret = new byte[DiffieHellman.PRIVATE_SIZE], tag = new byte[32];
        ByteBuffer.wrap(sealed).get(iv).get(secret).get(tag);
        if (!Sha256.equal(tag, signature(root, login, publicKey, iv, secret)))
            throw new IOException("Неверный пароль или повреждена запись ключа");
        if (!unlock) return null;
        protect(root, iv, secret);
        var pair = new DiffieHellman(secret);
        Arrays.fill(secret, (byte)0);
        if (!Sha256.equal(publicKey, pair.publicKey())) throw new IOException("Ключи DH не совпадают");
        return pair;
    }
}
