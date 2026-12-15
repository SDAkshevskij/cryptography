package cryptolab1;

public class DEAL implements ISymmetricCipher {
    private static final int BLOCK_SIZE = 16;
    private final FeistelNetwork feistelNetwork = new FeistelNetwork(
            new DEALKeyExpansion(), new DESRoundFunctionAdapter());

    @Override
    public DEAL newInstance() {
        return new DEAL();
    }

    @Override
    public int getBlockSize() {
        return BLOCK_SIZE;
    }

    @Override
    public void setKey(byte[] key) {
        if (key == null || (key.length != 16 && key.length != 24 && key.length != 32)) {
            throw new IllegalArgumentException("DEAL key must contain 16, 24 or 32 bytes");
        }
        feistelNetwork.setKey(key);
    }

    @Override
    public byte[] encryptBlock(byte[] block) {
        checkBlock(block);
        // FeistelNetwork returns R_n || L_n. DEAL notation keeps L_n || R_n.
        return swapHalves(feistelNetwork.encryptBlock(block));
    }

    @Override
    public byte[] decryptBlock(byte[] block) {
        checkBlock(block);
        // Undo the representation swap before the generic Feistel decryption.
        return feistelNetwork.decryptBlock(swapHalves(block));
    }

    private byte[] swapHalves(byte[] block) {
        int half = block.length / 2;
        byte[] result = new byte[block.length];
        System.arraycopy(block, half, result, 0, half);
        System.arraycopy(block, 0, result, half, half);
        return result;
    }

    private void checkBlock(byte[] block) {
        if (block == null || block.length != BLOCK_SIZE) {
            throw new IllegalArgumentException("DEAL block must contain 16 bytes");
        }
    }
}
