package cryptolab1;

public class FeistelNetwork {
    private final IKeyExpansion keyExpansion;
    private final IRoundTransformation roundTransformation;
    private byte[][] roundKeys;

    public FeistelNetwork(IKeyExpansion keyExpansion,
                          IRoundTransformation roundTransformation) {
        if (keyExpansion == null || roundTransformation == null) {
            throw new IllegalArgumentException("Feistel components must not be null");
        }
        this.keyExpansion = keyExpansion;
        this.roundTransformation = roundTransformation;
    }

    public void setKey(byte[] key) {
        if (key == null) {
            throw new IllegalArgumentException("Key must not be null");
        }
        byte[][] generated = keyExpansion.expandKey(key.clone());
        if (generated == null || generated.length == 0) {
            throw new IllegalArgumentException("No round keys were generated");
        }

        roundKeys = new byte[generated.length][];
        for (int i = 0; i < generated.length; i++) {
            if (generated[i] == null) {
                throw new IllegalArgumentException("Round key " + i + " is null");
            }
            roundKeys[i] = generated[i].clone();
        }
    }

    public byte[] encryptBlock(byte[] block) {
        return processBlock(block, false);
    }

    public byte[] decryptBlock(byte[] block) {
        return processBlock(block, true);
    }

    private byte[] processBlock(byte[] block, boolean decrypt) {
        checkBlock(block);
        checkRoundKeys();

        int halfSize = block.length / 2;
        byte[] left = new byte[halfSize];
        byte[] right = new byte[halfSize];
        System.arraycopy(block, 0, left, 0, halfSize);
        System.arraycopy(block, halfSize, right, 0, halfSize);

        for (int round = 0; round < roundKeys.length; round++) {
            int keyIndex = decrypt ? roundKeys.length - 1 - round : round;
            byte[] functionResult = roundTransformation.transform(right, roundKeys[keyIndex]);

            if (functionResult == null || functionResult.length != halfSize) {
                throw new IllegalStateException("Round function returned invalid block size");
            }

            byte[] newLeft = right;
            byte[] newRight = xor(left, functionResult);
            left = newLeft;
            right = newRight;
        }

        // Final Feistel swap: R_n || L_n.
        byte[] result = new byte[block.length];
        System.arraycopy(right, 0, result, 0, halfSize);
        System.arraycopy(left, 0, result, halfSize, halfSize);
        return result;
    }

    private byte[] xor(byte[] first, byte[] second) {
        byte[] result = new byte[first.length];
        for (int i = 0; i < first.length; i++) {
            result[i] = (byte) (first[i] ^ second[i]);
        }
        return result;
    }

    private void checkBlock(byte[] block) {
        if (block == null || block.length == 0 || block.length % 2 != 0) {
            throw new IllegalArgumentException("Feistel block must have positive even length");
        }
    }

    private void checkRoundKeys() {
        if (roundKeys == null || roundKeys.length == 0) {
            throw new IllegalStateException("Set key before encryption/decryption");
        }
    }
}
