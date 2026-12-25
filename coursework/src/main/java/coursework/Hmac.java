package coursework;

import java.util.Arrays;

final class Hmac {
    private final Sha256 inner = new Sha256();
    private final Sha256 outer = new Sha256();

    Hmac(byte[] key) {
        byte[] pad = Arrays.copyOf(key.length > 64 ? Sha256.hash(key) : key, 64);
        for (int i = 0; i < 64; i++) pad[i] ^= 0x36;
        inner.update(pad, 64);
        for (int i = 0; i < 64; i++) pad[i] ^= 0x36 ^ 0x5c;
        outer.update(pad, 64);
    }

    void update(byte[] bytes, int length) { inner.update(bytes, length); }

    byte[] finish() {
        outer.update(inner.finish(), 32);
        return outer.finish();
    }

    static byte[] tag(byte[] key, byte[]... parts) {
        var mac = new Hmac(key);
        for (byte[] part : parts) mac.update(part, part.length);
        return mac.finish();
    }


    static byte[] pbkdf2(byte[] password, byte[] salt, int iterations) {
        var mac = new Hmac(password);
        int[] innerState = mac.inner.saveState();
        int[] outerState = mac.outer.saveState();
        mac.update(salt, salt.length);
        mac.update(new byte[]{0, 0, 0, 1}, 4);
        byte[] u = mac.finish();
        byte[] result = u.clone();
        for (int i = 1; i < iterations; i++) {
            mac.inner.restoreAfterFirstBlock(innerState);
            mac.outer.restoreAfterFirstBlock(outerState);
            mac.update(u, u.length);
            u = mac.finish();
            for (int j = 0; j < result.length; j++) result[j] ^= u[j];
        }
        return result;
    }
}
