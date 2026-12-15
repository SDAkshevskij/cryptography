package cryptolab1;

public class DESKeyExpansion implements IKeyExpansion {
    private static final int[] PC1 = {
            57, 49, 41, 33, 25, 17, 9,
            1, 58, 50, 42, 34, 26, 18,
            10, 2, 59, 51, 43, 35, 27,
            19, 11, 3, 60, 52, 44, 36,
            63, 55, 47, 39, 31, 23, 15,
            7, 62, 54, 46, 38, 30, 22,
            14, 6, 61, 53, 45, 37, 29,
            21, 13, 5, 28, 20, 12, 4
    };

    private static final int[] PC2 = {
            14, 17, 11, 24, 1, 5,
            3, 28, 15, 6, 21, 10,
            23, 19, 12, 4, 26, 8,
            16, 7, 27, 20, 13, 2,
            41, 52, 31, 37, 47, 55,
            30, 40, 51, 45, 33, 48,
            44, 49, 39, 56, 34, 53,
            46, 42, 50, 36, 29, 32
    };

    private static final int[] SHIFTS = {
            1, 1, 2, 2, 2, 2, 2, 2,
            1, 2, 2, 2, 2, 2, 2, 1
    };

    @Override
    public byte[][] expandKey(byte[] key) {
        if (key == null || key.length != 8) {
            throw new IllegalArgumentException("DES key must contain 8 bytes");
        }

        byte[] permutedKey = BitPermutation.permute(
                key, PC1, BitOrder.MOST_SIGNIFICANT_FIRST, 1);

        int[] left = new int[28];
        int[] right = new int[28];
        for (int i = 0; i < 28; i++) {
            left[i] = getBit(permutedKey, i);
            right[i] = getBit(permutedKey, i + 28);
        }

        byte[][] roundKeys = new byte[16][];
        for (int round = 0; round < 16; round++) {
            left = rotateLeft(left, SHIFTS[round]);
            right = rotateLeft(right, SHIFTS[round]);

            byte[] combined = new byte[7];
            for (int i = 0; i < 28; i++) {
                setBit(combined, i, left[i]);
                setBit(combined, i + 28, right[i]);
            }

            roundKeys[round] = BitPermutation.permute(
                    combined, PC2, BitOrder.MOST_SIGNIFICANT_FIRST, 1);
        }
        return roundKeys;
    }

    private int getBit(byte[] data, int bitIndex) {
        int byteIndex = bitIndex / 8;
        int shift = 7 - bitIndex % 8;
        return ((data[byteIndex] & 0xFF) >> shift) & 1;
    }

    private void setBit(byte[] data, int bitIndex, int bit) {
        if (bit == 0) {
            return;
        }
        int byteIndex = bitIndex / 8;
        int shift = 7 - bitIndex % 8;
        data[byteIndex] = (byte) ((data[byteIndex] & 0xFF) | (1 << shift));
    }

    private int[] rotateLeft(int[] bits, int count) {
        int[] result = new int[bits.length];
        for (int i = 0; i < bits.length; i++) {
            result[i] = bits[(i + count) % bits.length];
        }
        return result;
    }
}
