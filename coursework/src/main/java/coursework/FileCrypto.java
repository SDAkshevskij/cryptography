package coursework;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.file.*;
import java.util.Arrays;

import static java.nio.charset.StandardCharsets.UTF_8;

public enum FileCrypto {
    Camellia, MAGENTA;

    // Версия, шифр, длина ключа в байтах, B, начальный счётчик. После шифртекста — HMAC.
    static final int HEADER = 3 + DiffieHellman.SIZE + 16;
    static final int OVERHEAD = HEADER + 32;

    void encrypt(Path source, Path target, String name, int bits, byte[] publicKey) throws IOException {
        if (bits != 128 && bits != 192 && bits != 256) throw new IOException("Недопустимая длина ключа");
        var ephemeral = new DiffieHellman();
        byte[] header = ByteBuffer.allocate(HEADER).put((byte)3).put((byte)ordinal()).put((byte)(bits / 8))
                .put(ephemeral.publicKey()).put(Account.random(16)).array();
        try (var in = new BufferedInputStream(Files.newInputStream(source));
             var out = new BufferedOutputStream(Files.newOutputStream(target, StandardOpenOption.CREATE_NEW))) {
            out.write(header);
            process(in, out, Files.size(source), name, header, ephemeral.sharedSecret(publicKey), false);
        }
    }

    static void decrypt(Path source, Path target, String name, DiffieHellman account) throws IOException {
        Path temp = Files.createTempFile(target.toAbsolutePath().getParent(), "crypto", ".tmp");
        try {
            try (var in = new BufferedInputStream(Files.newInputStream(source));
                 var out = new BufferedOutputStream(Files.newOutputStream(temp))) {
                byte[] header = in.readNBytes(HEADER);
                long size = Files.size(source) - OVERHEAD;
                if (size < 0 || header.length != HEADER || header[0] != 3 ||
                        header[1] < 0 || header[1] >= values().length ||
                        (header[2] != 16 && header[2] != 24 && header[2] != 32))
                    throw new IOException("Повреждён заголовок или файл старого формата");
                byte[] b = Arrays.copyOfRange(header, 3, 3 + DiffieHellman.SIZE);
                values()[header[1]].process(in, out, size, name, header, account.sharedSecret(b), true);
            }
            Files.move(temp, target);
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    static byte[] expand(byte[] prk, byte[] info) {
        return Hmac.tag(prk, info, new byte[]{1});
    }

    private void process(InputStream in, OutputStream out, long size, String name, byte[] header,
                         byte[] shared, boolean decrypt) throws IOException {
        byte[] counter = Arrays.copyOfRange(header, HEADER - 16, HEADER);
        byte[] prk = Hmac.tag(counter, shared);
        ISymmetricCipher cipher = this == Camellia ? new Camellia() : new Magenta();
        cipher.setKey(Arrays.copyOf(expand(prk, "cipher".getBytes(UTF_8)), header[2]));
        Hmac mac = new Hmac(expand(prk, "mac".getBytes(UTF_8)));
        mac.update(header, header.length);
        byte[] filename = name.getBytes(UTF_8);
        mac.update(new byte[]{(byte)filename.length}, 1);
        mac.update(filename, filename.length);
        byte[] buffer = new byte[65536];
        while (size > 0) {
            int n = (int)Math.min(buffer.length, size);
            if (in.readNBytes(buffer, 0, n) != n) throw new EOFException("Файл обрезан");
            if (decrypt) mac.update(buffer, n);
            ctr(cipher, counter, buffer, n);
            if (!decrypt) mac.update(buffer, n);
            out.write(buffer, 0, n);
            size -= n;
        }
        if (decrypt) {
            if (!Sha256.equal(in.readNBytes(32), mac.finish())) throw new IOException("Файл повреждён");
        } else out.write(mac.finish());
        if (in.read() != -1) throw new IOException("Размер файла изменился");
    }

    static void ctr(ISymmetricCipher cipher, byte[] counter, byte[] data, int length) {
        for (int i = 0; i < length; i += 16) {
            byte[] gamma = cipher.encryptBlock(counter);
            for (int j = 0; j < 16 && i+j < length; j++) data[i+j] ^= gamma[j];
            for (int j = counter.length - 1; j >= 0; j--) {
                if (++counter[j] != 0) break;
            }
        }
    }
}
