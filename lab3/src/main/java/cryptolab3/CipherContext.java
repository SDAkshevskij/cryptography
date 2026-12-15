package cryptolab3;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Arrays;

public final class CipherContext {
    private final ISymmetricCipher cipher;
    private final EncryptionMode mode;
    private final PaddingType padding;
    private final byte[] initializationVector;
    private final byte[] delta;
    private final int blockSize;

    public CipherContext(ISymmetricCipher cipher, byte[] key, EncryptionMode mode,
                         PaddingType padding, byte[] initializationVector) {
        this(cipher, key, mode, padding, initializationVector, initializationVector);
    }

    public CipherContext(ISymmetricCipher cipher, byte[] key, EncryptionMode mode,
                         PaddingType padding, byte[] initializationVector, byte[] delta) {
        if (cipher == null || key == null || mode == null || padding == null) {
            throw new IllegalArgumentException("Arguments must not be null");
        }
        this.cipher = cipher.newInstance();
        this.cipher.setKey(key.clone());
        this.mode = mode;
        this.padding = padding;
        this.blockSize = this.cipher.getBlockSize();
        if (mode == EncryptionMode.ECB) {
            this.initializationVector = null;
        } else {
            requireLength(initializationVector, blockSize, "IV");
            this.initializationVector = initializationVector.clone();
        }
        if (mode == EncryptionMode.RANDOM_DELTA) {
            requireLength(delta, blockSize, "Delta");
            this.delta = delta.clone();
        } else {
            this.delta = null;
        }
    }

    public byte[] encrypt(byte[] data) {
        if (data == null) {
            throw new IllegalArgumentException("Data must not be null");
        }
        return process(addPadding(data), true);
    }

    public byte[] decrypt(byte[] data) {
        if (data == null || data.length % blockSize != 0) {
            throw new IllegalArgumentException("Ciphertext length must be a multiple of block size");
        }
        return removePadding(process(data, false));
    }

    public void encryptFile(Path input, Path output) throws IOException {
        Files.write(output, encrypt(Files.readAllBytes(input)));
    }

    public void decryptFile(Path input, Path output) throws IOException {
        Files.write(output, decrypt(Files.readAllBytes(input)));
    }

    private byte[] process(byte[] data, boolean encryption) {
        byte[] result = new byte[data.length];
        byte[] feedback = mode == EncryptionMode.ECB ? null : initializationVector.clone();
        int blocks = data.length / blockSize;
        for (int index = 0; index < blocks; index++) {
            byte[] input = Arrays.copyOfRange(data, index * blockSize, (index + 1) * blockSize);
            byte[] output;
            switch (mode) {
                case ECB -> output = encryption
                        ? cipher.encryptBlock(input) : cipher.decryptBlock(input);
                case CBC -> {
                    if (encryption) {
                        output = cipher.encryptBlock(xor(input, feedback));
                        feedback = output;
                    } else {
                        output = xor(cipher.decryptBlock(input), feedback);
                        feedback = input;
                    }
                }
                case PCBC -> {
                    if (encryption) {
                        output = cipher.encryptBlock(xor(input, feedback));
                        feedback = xor(input, output);
                    } else {
                        output = xor(cipher.decryptBlock(input), feedback);
                        feedback = xor(output, input);
                    }
                }
                case CFB -> {
                    output = xor(input, cipher.encryptBlock(feedback));
                    feedback = encryption ? output : input;
                }
                case OFB -> {
                    feedback = cipher.encryptBlock(feedback);
                    output = xor(input, feedback);
                }
                case CTR -> output = xor(input,
                        cipher.encryptBlock(addCounter(initializationVector, index)));
                case RANDOM_DELTA -> {
                    byte[] randomValue = addScaled(initializationVector, delta, index);
                    output = encryption
                            ? cipher.encryptBlock(xor(input, randomValue))
                            : xor(cipher.decryptBlock(input), randomValue);
                }
                default -> throw new IllegalStateException("Unknown mode");
            }
            System.arraycopy(output, 0, result, index * blockSize, blockSize);
        }
        return result;
    }

    private byte[] addPadding(byte[] data) {
        int remainder = data.length % blockSize;
        if (padding == PaddingType.ZEROS) {
            if (remainder == 0) {
                return data.clone();
            }
            return Arrays.copyOf(data, data.length + blockSize - remainder);
        }

        int count = remainder == 0 ? blockSize : blockSize - remainder;
        byte[] result = Arrays.copyOf(data, data.length + count);
        if (padding == PaddingType.ANSI_X923) {
            result[result.length - 1] = (byte) count;
        } else if (padding == PaddingType.PKCS7) {
            Arrays.fill(result, data.length, result.length, (byte) count);
        } else {
            byte[] random = new byte[count - 1];
            new SecureRandom().nextBytes(random);
            System.arraycopy(random, 0, result, data.length, random.length);
            result[result.length - 1] = (byte) count;
        }
        return result;
    }

    private byte[] removePadding(byte[] data) {
        if (padding == PaddingType.ZEROS) {
            int length = data.length;
            while (length > 0 && data[length - 1] == 0) {
                length--;
            }
            return Arrays.copyOf(data, length);
        }
        if (data.length == 0) {
            throw new IllegalArgumentException("Padding block is missing");
        }
        int count = data[data.length - 1] & 0xFF;
        if (count < 1 || count > blockSize || count > data.length) {
            throw new IllegalArgumentException("Invalid padding");
        }
        if (padding == PaddingType.ANSI_X923) {
            for (int i = data.length - count; i < data.length - 1; i++) {
                if (data[i] != 0) {
                    throw new IllegalArgumentException("Invalid ANSI X.923 padding");
                }
            }
        } else if (padding == PaddingType.PKCS7) {
            for (int i = data.length - count; i < data.length; i++) {
                if ((data[i] & 0xFF) != count) {
                    throw new IllegalArgumentException("Invalid PKCS7 padding");
                }
            }
        }
        return Arrays.copyOf(data, data.length - count);
    }

    private byte[] xor(byte[] first, byte[] second) {
        byte[] result = new byte[first.length];
        for (int i = 0; i < first.length; i++) {
            result[i] = (byte) (first[i] ^ second[i]);
        }
        return result;
    }

    private byte[] addCounter(byte[] initial, int value) {
        byte[] result = initial.clone();
        long carry = value;
        for (int i = result.length - 1; i >= 0 && carry != 0; i--) {
            long sum = (result[i] & 0xFFL) + (carry & 0xFFL);
            result[i] = (byte) sum;
            carry = (carry >>> 8) + (sum >>> 8);
        }
        return result;
    }

    private byte[] addScaled(byte[] initial, byte[] increment, int multiplier) {
        byte[] result = new byte[initial.length];
        long carry = 0;
        for (int i = result.length - 1; i >= 0; i--) {
            long sum = (initial[i] & 0xFFL)
                    + (increment[i] & 0xFFL) * (long) multiplier + carry;
            result[i] = (byte) sum;
            carry = sum >>> 8;
        }
        return result;
    }

    private void requireLength(byte[] value, int length, String name) {
        if (value == null || value.length != length) {
            throw new IllegalArgumentException(name + " must contain " + length + " bytes");
        }
    }
}
