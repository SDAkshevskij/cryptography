package cryptolab3;

public final class Rijndael implements ISymmetricCipher, IKeyExpansion, IRoundTransformation {
    private final int blockSize;
    private final int columns;
    private final byte modulus;
    private final Gf256Service field = new Gf256Service();
    private byte[] sBox;
    private byte[] inverseSBox;
    private byte[][] roundKeys;

    public Rijndael(int blockSizeBits, byte modulus) {
        if (blockSizeBits != 128 && blockSizeBits != 192 && blockSizeBits != 256) {
            throw new IllegalArgumentException("Block size must be 128, 192 or 256 bits");
        }
        if (!field.isIrreducible(modulus)) {
            throw new ReduciblePolynomialException("The modulus is reducible over GF(2)");
        }
        this.blockSize = blockSizeBits / 8;
        this.columns = blockSize / 4;
        this.modulus = modulus;
    }

    @Override
    public ISymmetricCipher newInstance() {
        return new Rijndael(blockSize * 8, modulus);
    }

    @Override
    public int getBlockSize() {
        return blockSize;
    }

    @Override
    public void setKey(byte[] key) {
        roundKeys = expandKey(key);
    }

    @Override
    public byte[][] expandKey(byte[] key) {
        if (key == null || (key.length != 16 && key.length != 24 && key.length != 32)) {
            throw new IllegalArgumentException("Key must contain 16, 24 or 32 bytes");
        }
        int keyWords = key.length / 4;
        int rounds = Math.max(columns, keyWords) + 6;
        int wordCount = columns * (rounds + 1);
        byte[][] words = new byte[wordCount][4];

        for (int i = 0; i < keyWords; i++) {
            System.arraycopy(key, i * 4, words[i], 0, 4);
        }

        byte roundConstant = 1;
        for (int i = keyWords; i < wordCount; i++) {
            byte[] temporary = words[i - 1].clone();
            if (i % keyWords == 0) {
                temporary = rotateWord(temporary);
                substituteWord(temporary);
                temporary[0] ^= roundConstant;
                roundConstant = field.multiplyInField(roundConstant, (byte) 2, modulus);
            } else if (keyWords > 6 && i % keyWords == 4) {
                substituteWord(temporary);
            }
            for (int j = 0; j < 4; j++) {
                words[i][j] = (byte) (words[i - keyWords][j] ^ temporary[j]);
            }
        }

        byte[][] result = new byte[rounds + 1][blockSize];
        for (int round = 0; round <= rounds; round++) {
            for (int column = 0; column < columns; column++) {
                System.arraycopy(words[round * columns + column], 0,
                        result[round], column * 4, 4);
            }
        }
        return result;
    }

    @Override
    public byte[] transform(byte[] inputBlock, byte[] roundKey) {
        requireBlock(inputBlock);
        requireBlock(roundKey);
        byte[] state = inputBlock.clone();
        substituteBytes(state, forwardSBox());
        shiftRows(state, false);
        mixColumns(state, false);
        addRoundKey(state, roundKey);
        return state;
    }

    @Override
    public byte[] encryptBlock(byte[] block) {
        requireReady(block);
        byte[] state = block.clone();
        addRoundKey(state, roundKeys[0]);
        for (int round = 1; round < roundKeys.length - 1; round++) {
            state = transform(state, roundKeys[round]);
        }
        substituteBytes(state, forwardSBox());
        shiftRows(state, false);
        addRoundKey(state, roundKeys[roundKeys.length - 1]);
        return state;
    }

    @Override
    public byte[] decryptBlock(byte[] block) {
        requireReady(block);
        byte[] state = block.clone();
        addRoundKey(state, roundKeys[roundKeys.length - 1]);
        for (int round = roundKeys.length - 2; round > 0; round--) {
            shiftRows(state, true);
            substituteBytes(state, reverseSBox());
            addRoundKey(state, roundKeys[round]);
            mixColumns(state, true);
        }
        shiftRows(state, true);
        substituteBytes(state, reverseSBox());
        addRoundKey(state, roundKeys[0]);
        return state;
    }

    private byte[] forwardSBox() {
        if (sBox == null) {
            sBox = new byte[256];
            for (int i = 0; i < 256; i++) {
                int inverse = field.inverseOrZero((byte) i, modulus) & 0xFF;
                sBox[i] = (byte) (inverse
                        ^ rotateLeft(inverse, 1)
                        ^ rotateLeft(inverse, 2)
                        ^ rotateLeft(inverse, 3)
                        ^ rotateLeft(inverse, 4)
                        ^ 0x63);
            }
        }
        return sBox;
    }

    private byte[] reverseSBox() {
        if (inverseSBox == null) {
            inverseSBox = new byte[256];
            for (int i = 0; i < 256; i++) {
                int beforeInverse = rotateLeft(i, 1)
                        ^ rotateLeft(i, 3)
                        ^ rotateLeft(i, 6)
                        ^ 0x05;
                inverseSBox[i] = field.inverseOrZero((byte) beforeInverse, modulus);
            }
        }
        return inverseSBox;
    }

    private int rotateLeft(int value, int shift) {
        return ((value << shift) | (value >>> (8 - shift))) & 0xFF;
    }

    private byte[] rotateWord(byte[] word) {
        return new byte[]{word[1], word[2], word[3], word[0]};
    }

    private void substituteWord(byte[] word) {
        byte[] box = forwardSBox();
        for (int i = 0; i < word.length; i++) {
            word[i] = box[word[i] & 0xFF];
        }
    }

    private void substituteBytes(byte[] state, byte[] box) {
        for (int i = 0; i < state.length; i++) {
            state[i] = box[state[i] & 0xFF];
        }
    }

    private void shiftRows(byte[] state, boolean inverse) {
        int[] shifts = columns == 8 ? new int[]{0, 1, 3, 4} : new int[]{0, 1, 2, 3};
        byte[] copy = state.clone();
        for (int row = 1; row < 4; row++) {
            for (int column = 0; column < columns; column++) {
                int sourceColumn = inverse
                        ? (column - shifts[row] + columns) % columns
                        : (column + shifts[row]) % columns;
                state[column * 4 + row] = copy[sourceColumn * 4 + row];
            }
        }
    }

    private void mixColumns(byte[] state, boolean inverse) {
        for (int column = 0; column < columns; column++) {
            int offset = column * 4;
            byte a0 = state[offset];
            byte a1 = state[offset + 1];
            byte a2 = state[offset + 2];
            byte a3 = state[offset + 3];
            if (inverse) {
                state[offset] = sum(product(14, a0), product(11, a1),
                        product(13, a2), product(9, a3));
                state[offset + 1] = sum(product(9, a0), product(14, a1),
                        product(11, a2), product(13, a3));
                state[offset + 2] = sum(product(13, a0), product(9, a1),
                        product(14, a2), product(11, a3));
                state[offset + 3] = sum(product(11, a0), product(13, a1),
                        product(9, a2), product(14, a3));
            } else {
                state[offset] = sum(product(2, a0), product(3, a1), a2, a3);
                state[offset + 1] = sum(a0, product(2, a1), product(3, a2), a3);
                state[offset + 2] = sum(a0, a1, product(2, a2), product(3, a3));
                state[offset + 3] = sum(product(3, a0), a1, a2, product(2, a3));
            }
        }
    }

    private byte product(int coefficient, byte value) {
        return field.multiplyInField((byte) coefficient, value, modulus);
    }

    private byte sum(byte... values) {
        byte result = 0;
        for (byte value : values) {
            result = field.add(result, value);
        }
        return result;
    }

    private void addRoundKey(byte[] state, byte[] roundKey) {
        for (int i = 0; i < state.length; i++) {
            state[i] ^= roundKey[i];
        }
    }

    private void requireReady(byte[] block) {
        requireBlock(block);
        if (roundKeys == null) {
            throw new IllegalStateException("Key is not set");
        }
    }

    private void requireBlock(byte[] block) {
        if (block == null || block.length != blockSize) {
            throw new IllegalArgumentException("Block must contain " + blockSize + " bytes");
        }
    }
}
