package coursework;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.concurrent.CompletionException;

public enum FileCrypto {
    Camellia(1), MAGENTA(2);

    private final int id;

    FileCrypto(int id) { this.id = id; }

    void transform(Path source, Path target, String hexKey, boolean decrypt) {
        if (!hexKey.matches("[0-9a-fA-F]{32}([0-9a-fA-F]{16}){0,2}"))
            throw new IllegalArgumentException("Нужно 32, 48 или 64 шестнадцатеричные цифры ключа");
        try {
            process(source, target, HexFormat.of().parseHex(hexKey), decrypt);
        } catch (Exception e) {
            throw new CompletionException(e);
        }
    }

    // Формат: номер шифра (1), начальный счётчик (16), шифртекст, HMAC (32).
    private void process(Path source, Path target, byte[] key, boolean decrypt) throws Exception {
        ISymmetricCipher cipher = this == Camellia ? new Camellia() : new Magenta();
        cipher.setKey(key);
        Mac mac = Mac.getInstance("HmacSHA256");
        byte[] macKey = MessageDigest.getInstance("SHA-256").digest(key);
        mac.init(new SecretKeySpec(macKey, "HmacSHA256"));

        Path temp = Files.createTempFile(target.toAbsolutePath().getParent(), "crypto", ".tmp");
        try {
            try (var in = new BufferedInputStream(Files.newInputStream(source));
                 var out = new BufferedOutputStream(Files.newOutputStream(temp))) {
                byte[] counter = new byte[cipher.getBlockSize()];
                long size = Files.size(source);
                if (decrypt) {
                    size -= 1 + counter.length + mac.getMacLength();
                    if (size < 0 || in.read() != id || in.readNBytes(counter, 0, counter.length) != counter.length)
                        throw new IOException("Неверный алгоритм или повреждённый заголовок");
                } else {
                    new SecureRandom().nextBytes(counter);
                    out.write(id);
                    out.write(counter);
                }
                mac.update((byte)id);
                mac.update(counter);
                ctr(in, out, size, cipher, counter, mac, decrypt);
                if (decrypt) {
                    byte[] tag = in.readNBytes(mac.getMacLength());
                    if (!MessageDigest.isEqual(tag, mac.doFinal()))
                        throw new IOException("Неверный ключ или файл повреждён");
                } else {
                    out.write(mac.doFinal());
                }
                if (in.read() != -1) throw new IOException("Размер файла изменился");
            }
            Files.move(temp, target);
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    private static void ctr(InputStream in, OutputStream out, long remaining, ISymmetricCipher cipher,
                            byte[] counter, Mac mac, boolean decrypt) throws IOException {
        byte[] block = new byte[counter.length];
        while (remaining > 0) {
            int length = (int)Math.min(block.length, remaining);
            if (in.readNBytes(block, 0, length) != length) throw new EOFException("Файл обрезан");
            // В обоих направлениях HMAC считается по шифртексту.
            if (decrypt) mac.update(block, 0, length);
            byte[] gamma = cipher.encryptBlock(counter);
            for (int i = 0; i < length; i++) block[i] ^= gamma[i];
            if (!decrypt) mac.update(block, 0, length);
            out.write(block, 0, length);
            remaining -= length;
            for (int i = counter.length - 1; i >= 0; i--) {
                counter[i]++;
                if (counter[i] != 0) break;
            }
        }
    }
}
