package coursework;

import java.nio.ByteBuffer;

// Обозначения и константы из RFC 3713, раздел 2.
public final class Camellia implements ISymmetricCipher {
    private static final int[] S = {
        112,130, 44,236,179, 39,192,229,228,133, 87, 53,234, 12,174, 65,
         35,239,107,147, 69, 25,165, 33,237, 14, 79, 78, 29,101,146,189,
        134,184,175,143,124,235, 31,206, 62, 48,220, 95, 94,197, 11, 26,
        166,225, 57,202,213, 71, 93, 61,217,  1, 90,214, 81, 86,108, 77,
        139, 13,154,102,251,204,176, 45,116, 18, 43, 32,240,177,132,153,
        223, 76,203,194, 52,126,118,  5,109,183,169, 49,209, 23,  4,215,
         20, 88, 58, 97,222, 27, 17, 28, 50, 15,156, 22, 83, 24,242, 34,
        254, 68,207,178,195,181,122,145, 36,  8,232,168, 96,252,105, 80,
        170,208,160,125,161,137, 98,151, 84, 91, 30,149,224,255,100,210,
         16,196,  0, 72,163,247,117,219,138,  3,230,218,  9, 63,221,148,
        135, 92,131,  2,205, 74,144, 51,115,103,246,243,157,127,191,226,
         82,155,216, 38,200, 55,198, 59,129,150,111, 75, 19,190, 99, 46,
        233,121,167,140,159,110,188,142, 41,245,249,182, 47,253,180, 89,
        120,152,  6,106,231, 70,113,186,212, 37,171, 66,136,162,141,250,
        114,  7,185, 85,248,238,172, 10, 54, 73, 42,104, 60, 56,241,164,
         64, 40,211,123,187,201, 67,193, 21,227,173,244,119,199,128,158
    };

    private record Pair(long left, long right) {
        Pair rotate(int bits) {
            if (bits >= 64) return new Pair(right, left).rotate(bits - 64);
            if (bits == 0) return this;
            return new Pair((left << bits) | (right >>> (64 - bits)),
                            (right << bits) | (left >>> (64 - bits)));
        }
    }

    private Pair before, after;
    private Pair[] rounds, layers;

    public Camellia newInstance() { return new Camellia(); }
    public int getBlockSize() { return 16; }

    public void setKey(byte[] key) {
        if (key.length != 16 && key.length != 24 && key.length != 32)
            throw new IllegalArgumentException("Ключ Camellia должен содержать 16, 24 или 32 байта");
        ByteBuffer bytes = ByteBuffer.wrap(key);
        Pair kl = new Pair(bytes.getLong(), bytes.getLong());
        Pair kr = new Pair(0, 0);
        if (key.length > 16) {
            long high = bytes.getLong();
            kr = new Pair(high, key.length == 24 ? ~high : bytes.getLong());
        }

        long left = kl.left ^ kr.left;
        long right = kl.right ^ kr.right;
        right ^= f(left ^ 0xA09E667F3BCC908BL);
        left ^= f(right ^ 0xB67AE8584CAA73B2L);
        left ^= kl.left;
        right ^= kl.right;
        right ^= f(left ^ 0xC6EF372FE94F82BEL);
        left ^= f(right ^ 0x54FF53A5F1D36F1CL);
        Pair ka = new Pair(left, right);

        before = kl;
        if (key.length == 16) {
            // k9 и k10 берутся из разных 128-битных слов.
            Pair mixed = new Pair(ka.rotate(45).left, kl.rotate(60).right);
            rounds = new Pair[] {
                ka, kl.rotate(15), ka.rotate(15),
                kl.rotate(45), mixed, ka.rotate(60),
                kl.rotate(94), ka.rotate(94), kl.rotate(111)
            };
            layers = new Pair[] {ka.rotate(30), kl.rotate(77)};
            after = ka.rotate(111);
        } else {
            left ^= kr.left;
            right ^= kr.right;
            right ^= f(left ^ 0x10E527FADE682D1DL);
            left ^= f(right ^ 0xB05688C2B3E6C1FDL);
            Pair kb = new Pair(left, right);
            rounds = new Pair[] {
                kb, kr.rotate(15), ka.rotate(15),
                kb.rotate(30), kl.rotate(45), ka.rotate(45),
                kr.rotate(60), kb.rotate(60), kl.rotate(77),
                kr.rotate(94), ka.rotate(94), kl.rotate(111)
            };
            layers = new Pair[] {kr.rotate(30), kl.rotate(60), ka.rotate(77)};
            after = kb.rotate(111);
        }
    }

    private static int rotateByte(int x, int bits) {
        return ((x << bits) | (x >>> (8 - bits))) & 255;
    }

    // На входе уже выполнен XOR с раундовым ключом.
    private static long f(long x) {
        int a = S[(int)(x >>> 56)];
        int b = rotateByte(S[(int)(x >>> 48) & 255], 1);
        int c = rotateByte(S[(int)(x >>> 40) & 255], 7);
        int d = S[rotateByte((int)(x >>> 32) & 255, 1)];
        int e = rotateByte(S[(int)(x >>> 24) & 255], 1);
        int f = rotateByte(S[(int)(x >>> 16) & 255], 7);
        int g = S[rotateByte((int)(x >>> 8) & 255, 1)];
        int h = S[(int)x & 255];
        return (long)(a ^ c ^ d ^ f ^ g ^ h) << 56
             | (long)(a ^ b ^ d ^ e ^ g ^ h) << 48
             | (long)(a ^ b ^ c ^ e ^ f ^ h) << 40
             | (long)(b ^ c ^ d ^ e ^ f ^ g) << 32
             | (long)(a ^ b ^ f ^ g ^ h) << 24
             | (long)(b ^ c ^ e ^ g ^ h) << 16
             | (long)(c ^ d ^ e ^ f ^ h) << 8
             | (a ^ d ^ e ^ f ^ g);
    }

    private static long fl(long x, long key, boolean inverse) {
        int high = (int)(x >>> 32);
        int low = (int)x;
        if (inverse) high ^= low | (int)key;
        low ^= Integer.rotateLeft(high & (int)(key >>> 32), 1);
        if (!inverse) high ^= low | (int)key;
        return ((long)high << 32) | Integer.toUnsignedLong(low);
    }

    public byte[] encryptBlock(byte[] block) { return transform(block, false); }
    public byte[] decryptBlock(byte[] block) { return transform(block, true); }

    private byte[] transform(byte[] block, boolean decrypt) {
        if (rounds == null) throw new IllegalStateException("Задайте ключ");
        if (block.length != 16) throw new IllegalArgumentException("Блок должен содержать 16 байт");
        ByteBuffer input = ByteBuffer.wrap(block);
        Pair start = decrypt ? after : before;
        Pair end = decrypt ? before : after;
        long left = input.getLong() ^ start.left;
        long right = input.getLong() ^ start.right;

        for (int i = 0; i < rounds.length; i++) {
            if (i > 0 && i % 3 == 0) {
                int layer = i / 3 - 1;
                Pair k = layers[decrypt ? layers.length - 1 - layer : layer];
                left = fl(left, decrypt ? k.right : k.left, false);
                right = fl(right, decrypt ? k.left : k.right, true);
            }
            Pair k = rounds[decrypt ? rounds.length - 1 - i : i];
            right ^= f(left ^ (decrypt ? k.right : k.left));
            left ^= f(right ^ (decrypt ? k.left : k.right));
        }
        return ByteBuffer.allocate(16).putLong(right ^ end.left).putLong(left ^ end.right).array();
    }
}
