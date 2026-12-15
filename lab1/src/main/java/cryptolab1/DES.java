package cryptolab1;

public class DES implements ISymmetricCipher {
    private static final int[] IP = {
            58, 50, 42, 34, 26, 18, 10, 2,
            60, 52, 44, 36, 28, 20, 12, 4,
            62, 54, 46, 38, 30, 22, 14, 6,
            64, 56, 48, 40, 32, 24, 16, 8,
            57, 49, 41, 33, 25, 17, 9, 1,
            59, 51, 43, 35, 27, 19, 11, 3,
            61, 53, 45, 37, 29, 21, 13, 5,
            63, 55, 47, 39, 31, 23, 15, 7
    };

    private static final int[] FINAL_PERMUTATION = {
            40, 8, 48, 16, 56, 24, 64, 32,
            39, 7, 47, 15, 55, 23, 63, 31,
            38, 6, 46, 14, 54, 22, 62, 30,
            37, 5, 45, 13, 53, 21, 61, 29,
            36, 4, 44, 12, 52, 20, 60, 28,
            35, 3, 43, 11, 51, 19, 59, 27,
            34, 2, 42, 10, 50, 18, 58, 26,
            33, 1, 41, 9, 49, 17, 57, 25
    };

    private final FeistelNetwork feistelNetwork = new FeistelNetwork(
            new DESKeyExpansion(), new DESRoundTransformation());

    @Override
    public DES newInstance() {
        return new DES();
    }

    @Override
    public int getBlockSize() {
        return 8;
    }

    @Override
    public void setKey(byte[] key) {
        if (key == null || key.length != 8) {
            throw new IllegalArgumentException("DES key must contain 8 bytes");
        }
        feistelNetwork.setKey(key);
    }

    @Override
    public byte[] encryptBlock(byte[] block) {
        checkBlock(block);
        byte[] afterIp = BitPermutation.permute(
                block, IP, BitOrder.MOST_SIGNIFICANT_FIRST, 1);
        byte[] afterRounds = feistelNetwork.encryptBlock(afterIp);
        return BitPermutation.permute(
                afterRounds, FINAL_PERMUTATION, BitOrder.MOST_SIGNIFICANT_FIRST, 1);
    }

    @Override
    public byte[] decryptBlock(byte[] block) {
        checkBlock(block);
        byte[] afterIp = BitPermutation.permute(
                block, IP, BitOrder.MOST_SIGNIFICANT_FIRST, 1);
        byte[] afterRounds = feistelNetwork.decryptBlock(afterIp);
        return BitPermutation.permute(
                afterRounds, FINAL_PERMUTATION, BitOrder.MOST_SIGNIFICANT_FIRST, 1);
    }

    private void checkBlock(byte[] block) {
        if (block == null || block.length != 8) {
            throw new IllegalArgumentException("DES block must contain 8 bytes");
        }
    }
}
