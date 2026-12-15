package coursework;

import java.nio.ByteBuffer;

public final class Magenta implements ISymmetricCipher {
    private static final int[] SBOX = new int[256];
    private long[] rounds;

    static {
        // Степени x по модулю x^8 + x^6 + x^5 + x^2 + 1. SBOX[255] = 0.
        int value = 1;
        for (int i = 0; i < 255; i++) {
            SBOX[i] = value;
            value <<= 1;
            if (value >= 256) value ^= 0x165;
        }
    }

    public Magenta newInstance() { return new Magenta(); }
    public int getBlockSize() { return 16; }

    public void setKey(byte[] key) {
        int[] order = switch (key.length) {
            case 16 -> new int[] {0, 0, 1, 1, 0, 0};
            case 24 -> new int[] {0, 1, 2, 2, 1, 0};
            case 32 -> new int[] {0, 1, 2, 3, 3, 2, 1, 0};
            default -> throw new IllegalArgumentException("Ключ MAGENTA должен содержать 16, 24 или 32 байта");
        };
        ByteBuffer bytes = ByteBuffer.wrap(key);
        rounds = new long[order.length];
        for (int i = 0; i < order.length; i++) rounds[i] = bytes.getLong(8 * order[i]);
    }

    private static void pi(int[] input, int[] output) {
        for (int i = 0; i < 8; i++) {
            int x = input[i];
            int y = input[i + 8];
            output[2 * i] = SBOX[x ^ SBOX[y]];
            output[2 * i + 1] = SBOX[y ^ SBOX[x]];
        }
    }

    private static long f(long right, long key) {
        int[] input = new int[16];
        int[] state = new int[16];
        int[] temp = new int[16];
        for (int i = 0; i < 8; i++) {
            int shift = 56 - 8 * i;
            input[i] = (int)(right >>> shift) & 255;
            input[i + 8] = (int)(key >>> shift) & 255;
        }

        // C(k) = T(input XOR S(C(k-1))). Перестановка S собирает чётные байты перед нечётными.
        for (int step = 0; step < 3; step++) {
            for (int i = 0; i < 8; i++) {
                temp[i] = input[i] ^ state[2 * i];
                temp[i + 8] = input[i + 8] ^ state[2 * i + 1];
            }

            pi(temp, state);
            pi(state, temp);
            pi(temp, state);
            pi(state, temp);
            int[] previous = state;
            state = temp;
            temp = previous;
        }
        long result = 0;
        for (int i = 0; i < 16; i += 2) result = (result << 8) | state[i];
        return result;
    }

    public byte[] encryptBlock(byte[] block) { return transform(block, false); }
    public byte[] decryptBlock(byte[] block) { return transform(block, true); }

    private byte[] transform(byte[] block, boolean decrypt) {
        if (rounds == null) throw new IllegalStateException("Задайте ключ");
        if (block.length != 16) throw new IllegalArgumentException("Блок должен содержать 16 байт");
        ByteBuffer bytes = ByteBuffer.wrap(block);
        // Порядок ключей симметричен. Для обратного хода меняем половины на входе и выходе.
        long left = bytes.getLong(decrypt ? 8 : 0);
        long right = bytes.getLong(decrypt ? 0 : 8);
        for (long key : rounds) {
            long next = left ^ f(right, key);
            left = right;
            right = next;
        }
        bytes = ByteBuffer.allocate(16);
        if (decrypt) return bytes.putLong(right).putLong(left).array();
        return bytes.putLong(left).putLong(right).array();
    }
}
