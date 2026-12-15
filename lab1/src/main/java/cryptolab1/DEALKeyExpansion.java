package cryptolab1;

public class DEALKeyExpansion implements IKeyExpansion {
    private static final byte[] FIXED_DES_KEY = {
            0x01, 0x23, 0x45, 0x67,
            (byte) 0x89, (byte) 0xAB, (byte) 0xCD, (byte) 0xEF
    };

    private static final byte[][] ROUND_CONSTANTS = {
            {(byte) 0x80, 0, 0, 0, 0, 0, 0, 0},
            {(byte) 0x40, 0, 0, 0, 0, 0, 0, 0},
            {(byte) 0x20, 0, 0, 0, 0, 0, 0, 0},
            {(byte) 0x10, 0, 0, 0, 0, 0, 0, 0}
    };

    @Override
    public byte[][] expandKey(byte[] key) {
        if (key == null || (key.length != 16 && key.length != 24 && key.length != 32)) {
            throw new IllegalArgumentException("DEAL key must contain 16, 24 or 32 bytes");
        }

        int partCount = key.length / 8;
        int roundCount = key.length == 32 ? 8 : 6;

        byte[][] keyParts = new byte[partCount][8];
        for (int i = 0; i < partCount; i++) {
            System.arraycopy(key, i * 8, keyParts[i], 0, 8);
        }

        byte[][] roundKeys = new byte[roundCount][];
        DES fixedDes = new DES();
        fixedDes.setKey(FIXED_DES_KEY);

        for (int round = 0; round < roundCount; round++) {
            byte[] value = keyParts[round % partCount].clone();

            if (round > 0) {
                value = xor(value, roundKeys[round - 1]);
            }

            if (round >= partCount) {
                value = xor(value, ROUND_CONSTANTS[round - partCount]);
            }

            roundKeys[round] = fixedDes.encryptBlock(value);
        }

        return roundKeys;
    }

    private byte[] xor(byte[] first, byte[] second) {
        byte[] result = new byte[first.length];
        for (int i = 0; i < first.length; i++) {
            result[i] = (byte) (first[i] ^ second[i]);
        }
        return result;
    }
}
