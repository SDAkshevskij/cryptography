package cryptolab1;

public final class BitPermutation {
    private BitPermutation() {
    }

    public static byte[] permute(byte[] value, int[] permutationRule,
                                 BitOrder bitOrder, int firstBitNumber) {
        if (value == null || permutationRule == null || bitOrder == null) {
            throw new IllegalArgumentException("Arguments must not be null");
        }
        if (firstBitNumber != 0 && firstBitNumber != 1) {
            throw new IllegalArgumentException("firstBitNumber must be 0 or 1");
        }

        int inputBitCount = value.length * 8;
        byte[] result = new byte[(permutationRule.length + 7) / 8];

        for (int outputBitIndex = 0; outputBitIndex < permutationRule.length; outputBitIndex++) {
            int inputBitIndex = permutationRule[outputBitIndex] - firstBitNumber;
            if (inputBitIndex < 0 || inputBitIndex >= inputBitCount) {
                throw new IllegalArgumentException(
                        "P-block contains invalid bit number: " + permutationRule[outputBitIndex]);
            }

            int bit = getBit(value, inputBitIndex, bitOrder);
            setBit(result, outputBitIndex, bit, bitOrder);
        }
        return result;
    }

    private static int getBit(byte[] data, int bitIndex, BitOrder bitOrder) {
        int byteIndex = bitIndex / 8;
        int bitIndexInByte = bitIndex % 8;
        int shift = bitOrder == BitOrder.LEAST_SIGNIFICANT_FIRST
                ? bitIndexInByte
                : 7 - bitIndexInByte;
        return ((data[byteIndex] & 0xFF) >> shift) & 1;
    }

    private static void setBit(byte[] data, int bitIndex, int bit, BitOrder bitOrder) {
        if (bit == 0) {
            return;
        }
        int byteIndex = bitIndex / 8;
        int bitIndexInByte = bitIndex % 8;
        int shift = bitOrder == BitOrder.LEAST_SIGNIFICANT_FIRST
                ? bitIndexInByte
                : 7 - bitIndexInByte;
        data[byteIndex] = (byte) ((data[byteIndex] & 0xFF) | (1 << shift));
    }
}
