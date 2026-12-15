package cryptolab1;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Random;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.stream.IntStream;

public class SymmetricCipherContext {
    private final ISymmetricCipher cipher;
    private final EncryptionMode mode;
    private final PaddingType padding;
    private final byte[] initializationVector;
    private final byte[] randomDelta;
    private final int blockSize;

    public SymmetricCipherContext(ISymmetricCipher cipher, byte[] key,
                                  EncryptionMode mode, PaddingType padding) {
        this(cipher, key, mode, padding, null);
    }

    public SymmetricCipherContext(ISymmetricCipher cipher, byte[] key,
                                  EncryptionMode mode, PaddingType padding,
                                  byte[] initializationVector,
                                  Object... additionalParameters) {
        if (cipher == null || key == null || mode == null || padding == null) {
            throw new IllegalArgumentException("Cipher, key, mode and padding must not be null");
        }

        this.cipher = cipher.newInstance();
        if (this.cipher == null || this.cipher == cipher) {
            throw new IllegalArgumentException("Cipher must create an independent instance");
        }
        this.mode = mode;
        this.padding = padding;
        this.cipher.setKey(key.clone());
        this.blockSize = this.cipher.getBlockSize();

        if (blockSize <= 0) {
            throw new IllegalArgumentException("Block size must be positive");
        }

        if (mode == EncryptionMode.ECB) {
            this.initializationVector = null;
        } else {
            if (initializationVector == null || initializationVector.length != blockSize) {
                throw new IllegalArgumentException("IV length must be equal to block size");
            }
            this.initializationVector = initializationVector.clone();
        }

        int additionalParameterCount = additionalParameters == null ? 0 : additionalParameters.length;
        if (additionalParameterCount > 1) {
            throw new IllegalArgumentException("Only one additional parameter is supported");
        }
        if (additionalParameterCount == 1 && !(additionalParameters[0] instanceof byte[])) {
            throw new IllegalArgumentException("Additional parameter must be byte[] delta");
        }

        if (mode == EncryptionMode.RANDOM_DELTA) {
            byte[] delta = additionalParameterCount == 1
                    ? (byte[]) additionalParameters[0]
                    : this.initializationVector;
            if (delta.length != blockSize) {
                throw new IllegalArgumentException("Delta length must be equal to block size");
            }
            this.randomDelta = delta.clone();
        } else {
            if (additionalParameterCount == 1) {
                throw new IllegalArgumentException("Additional parameter is supported only for Random Delta mode");
            }
            this.randomDelta = null;
        }
    }

    public CompletableFuture<byte[]> encryptAsync(byte[] data) {
        if (data == null) {
            throw new IllegalArgumentException("Data must not be null");
        }
        byte[] copy = data.clone();
        return CompletableFuture.supplyAsync(() -> encrypt(copy));
    }

    public CompletableFuture<byte[]> decryptAsync(byte[] data) {
        if (data == null) {
            throw new IllegalArgumentException("Data must not be null");
        }
        byte[] copy = data.clone();
        return CompletableFuture.supplyAsync(() -> decrypt(copy));
    }

    public CompletableFuture<byte[]> decryptAsync(byte[] data, int originalLength) {
        checkOriginalLength(originalLength);
        if (data == null) {
            throw new IllegalArgumentException("Data must not be null");
        }
        byte[] copy = data.clone();
        return CompletableFuture.supplyAsync(() -> decrypt(copy, originalLength));
    }

    public CompletableFuture<Void> encryptAsync(byte[] data, ByteArrayResult result) {
        if (result == null) {
            throw new IllegalArgumentException("Result holder must not be null");
        }
        return encryptAsync(data).thenAccept(result::setValue);
    }

    public CompletableFuture<Void> decryptAsync(byte[] data, ByteArrayResult result) {
        if (result == null) {
            throw new IllegalArgumentException("Result holder must not be null");
        }
        return decryptAsync(data).thenAccept(result::setValue);
    }

    public CompletableFuture<Void> decryptAsync(byte[] data, ByteArrayResult result,
                                                int originalLength) {
        if (result == null) {
            throw new IllegalArgumentException("Result holder must not be null");
        }
        return decryptAsync(data, originalLength).thenAccept(result::setValue);
    }

    public CompletableFuture<Void> encryptAsync(String inputFilePath, String outputFilePath) {
        return CompletableFuture.runAsync(() -> {
            try {
                byte[] data = Files.readAllBytes(Path.of(inputFilePath));
                byte[] encrypted = encrypt(data);
                Files.write(Path.of(outputFilePath), encrypted);
            } catch (IOException e) {
                throw new CompletionException(e);
            }
        });
    }

    public CompletableFuture<Void> decryptAsync(String inputFilePath, String outputFilePath) {
        return decryptFileAsync(inputFilePath, outputFilePath, null);
    }

    public CompletableFuture<Void> decryptAsync(String inputFilePath, String outputFilePath,
                                                int originalLength) {
        checkOriginalLength(originalLength);
        return decryptFileAsync(inputFilePath, outputFilePath, originalLength);
    }

    private CompletableFuture<Void> decryptFileAsync(String inputFilePath, String outputFilePath,
                                                     Integer originalLength) {
        return CompletableFuture.runAsync(() -> {
            try {
                byte[] data = Files.readAllBytes(Path.of(inputFilePath));
                byte[] decrypted = decrypt(data, originalLength);
                Files.write(Path.of(outputFilePath), decrypted);
            } catch (IOException e) {
                throw new CompletionException(e);
            }
        });
    }

    private byte[] encrypt(byte[] data) {
        byte[] padded = addPadding(data);
        return switch (mode) {
            case ECB -> encryptECB(padded);
            case CBC -> encryptCBC(padded);
            case PCBC -> encryptPCBC(padded);
            case CFB -> encryptCFB(padded);
            case OFB -> processOFB(padded);
            case CTR -> processCTR(padded);
            case RANDOM_DELTA -> encryptRandomDelta(padded);
        };
    }

    private byte[] decrypt(byte[] data) {
        return decrypt(data, null);
    }

    private byte[] decrypt(byte[] data, Integer originalLength) {
        if (data.length % blockSize != 0) {
            throw new IllegalArgumentException("Ciphertext length must be a multiple of block size");
        }

        byte[] plain = switch (mode) {
            case ECB -> decryptECB(data);
            case CBC -> decryptCBC(data);
            case PCBC -> decryptPCBC(data);
            case CFB -> decryptCFB(data);
            case OFB -> processOFB(data);
            case CTR -> processCTR(data);
            case RANDOM_DELTA -> decryptRandomDelta(data);
        };
        if (originalLength == null) {
            return removePadding(plain);
        }
        int paddingLength = plain.length - originalLength;
        if (originalLength > plain.length || paddingLength >= blockSize) {
            throw new IllegalArgumentException("Original length does not match padded data");
        }
        for (int i = originalLength; i < plain.length; i++) {
            if (plain[i] != 0) {
                throw new IllegalArgumentException("Invalid Zeros padding");
            }
        }
        return copyPrefix(plain, originalLength);
    }

    private void checkOriginalLength(int originalLength) {
        if (padding != PaddingType.ZEROS || originalLength < 0) {
            throw new IllegalArgumentException("Nonnegative original length is only supported for Zeros padding");
        }
    }

    private byte[] encryptECB(byte[] data) {
        byte[] result = new byte[data.length];
        int blockCount = data.length / blockSize;
        IntStream.range(0, blockCount).parallel().forEach(i -> {
            byte[] encrypted = cipher.encryptBlock(getBlock(data, i));
            checkBlockSize(encrypted);
            putBlock(result, encrypted, i);
        });
        return result;
    }

    private byte[] decryptECB(byte[] data) {
        byte[] result = new byte[data.length];
        int blockCount = data.length / blockSize;
        IntStream.range(0, blockCount).parallel().forEach(i -> {
            byte[] decrypted = cipher.decryptBlock(getBlock(data, i));
            checkBlockSize(decrypted);
            putBlock(result, decrypted, i);
        });
        return result;
    }

    private byte[] encryptCBC(byte[] data) {
        byte[] result = new byte[data.length];
        byte[] previous = initializationVector.clone();
        int blockCount = data.length / blockSize;

        for (int i = 0; i < blockCount; i++) {
            byte[] mixed = xor(getBlock(data, i), previous);
            byte[] encrypted = cipher.encryptBlock(mixed);
            checkBlockSize(encrypted);
            putBlock(result, encrypted, i);
            previous = encrypted;
        }
        return result;
    }

    private byte[] decryptCBC(byte[] data) {
        byte[] result = new byte[data.length];
        int blockCount = data.length / blockSize;

        IntStream.range(0, blockCount).parallel().forEach(i -> {
            byte[] current = getBlock(data, i);
            byte[] previous = i == 0 ? initializationVector : getBlock(data, i - 1);
            byte[] decrypted = cipher.decryptBlock(current);
            checkBlockSize(decrypted);
            putBlock(result, xor(decrypted, previous), i);
        });
        return result;
    }

    private byte[] encryptPCBC(byte[] data) {
        byte[] result = new byte[data.length];
        byte[] feedback = initializationVector.clone();
        int blockCount = data.length / blockSize;

        for (int i = 0; i < blockCount; i++) {
            byte[] plain = getBlock(data, i);
            byte[] encrypted = cipher.encryptBlock(xor(plain, feedback));
            checkBlockSize(encrypted);
            putBlock(result, encrypted, i);
            feedback = xor(plain, encrypted);
        }
        return result;
    }

    private byte[] decryptPCBC(byte[] data) {
        byte[] result = new byte[data.length];
        int blockCount = data.length / blockSize;
        byte[][] contributions = new byte[blockCount][];
        IntStream.range(0, blockCount).parallel().forEach(i -> {
            byte[] decrypted = cipher.decryptBlock(getBlock(data, i));
            checkBlockSize(decrypted);
            byte[] previous = i == 0 ? initializationVector : getBlock(data, i - 1);
            contributions[i] = xor(decrypted, previous);
        });

        Arrays.parallelPrefix(contributions, this::xor);
        IntStream.range(0, blockCount).parallel().forEach(i ->
                putBlock(result, contributions[i], i));
        return result;
    }
    
    private byte[] encryptCFB(byte[] data) {
        byte[] result = new byte[data.length];
        byte[] previous = initializationVector.clone();
        int blockCount = data.length / blockSize;

        for (int i = 0; i < blockCount; i++) {
            byte[] gamma = cipher.encryptBlock(previous);
            checkBlockSize(gamma);
            byte[] encrypted = xor(getBlock(data, i), gamma);
            putBlock(result, encrypted, i);
            previous = encrypted;
        }
        return result;
    }

    private byte[] decryptCFB(byte[] data) {
        byte[] result = new byte[data.length];
        int blockCount = data.length / blockSize;

        IntStream.range(0, blockCount).parallel().forEach(i -> {
            byte[] encrypted = getBlock(data, i);
            byte[] previous = i == 0 ? initializationVector : getBlock(data, i - 1);
            byte[] gamma = cipher.encryptBlock(previous);
            checkBlockSize(gamma);
            putBlock(result, xor(encrypted, gamma), i);
        });
        return result;
    }

    private byte[] processOFB(byte[] data) {
        byte[] result = new byte[data.length];
        byte[] feedback = initializationVector.clone();
        int blockCount = data.length / blockSize;

        for (int i = 0; i < blockCount; i++) {
            feedback = cipher.encryptBlock(feedback);
            checkBlockSize(feedback);
            putBlock(result, xor(getBlock(data, i), feedback), i);
        }
        return result;
    }

    private byte[] processCTR(byte[] data) {
        byte[] result = new byte[data.length];
        int blockCount = data.length / blockSize;

        IntStream.range(0, blockCount).parallel().forEach(i -> {
            byte[] counter = addUnsigned(initializationVector, i);
            byte[] gamma = cipher.encryptBlock(counter);
            checkBlockSize(gamma);
            putBlock(result, xor(getBlock(data, i), gamma), i);
        });
        return result;
    }

    // Random Delta: R_i = IV + i * Delta, C_i = E(P_i XOR R_i).
    private byte[] encryptRandomDelta(byte[] data) {
        byte[] result = new byte[data.length];
        int blockCount = data.length / blockSize;

        IntStream.range(0, blockCount).parallel().forEach(i -> {
            byte[] randomValue = addScaledUnsigned(initializationVector, randomDelta, i);
            byte[] encrypted = cipher.encryptBlock(xor(getBlock(data, i), randomValue));
            checkBlockSize(encrypted);
            putBlock(result, encrypted, i);
        });
        return result;
    }

    private byte[] decryptRandomDelta(byte[] data) {
        byte[] result = new byte[data.length];
        int blockCount = data.length / blockSize;

        IntStream.range(0, blockCount).parallel().forEach(i -> {
            byte[] randomValue = addScaledUnsigned(initializationVector, randomDelta, i);
            byte[] decrypted = cipher.decryptBlock(getBlock(data, i));
            checkBlockSize(decrypted);
            putBlock(result, xor(decrypted, randomValue), i);
        });
        return result;
    }

    private byte[] addPadding(byte[] data) {
        int remainder = data.length % blockSize;

        if (padding == PaddingType.ZEROS) {
            if (remainder == 0) {
                return data.clone();
            }
            byte[] result = new byte[data.length + blockSize - remainder];
            System.arraycopy(data, 0, result, 0, data.length);
            return result;
        }

        int paddingLength = remainder == 0 ? blockSize : blockSize - remainder;
        byte[] result = new byte[data.length + paddingLength];
        System.arraycopy(data, 0, result, 0, data.length);

        switch (padding) {
            case ANSI_X923 -> result[result.length - 1] = (byte) paddingLength;
            case PKCS7 -> {
                for (int i = data.length; i < result.length; i++) {
                    result[i] = (byte) paddingLength;
                }
            }
            case ISO_10126 -> {
                Random random = new Random();
                for (int i = data.length; i < result.length - 1; i++) {
                    result[i] = (byte) random.nextInt(256);
                }
                result[result.length - 1] = (byte) paddingLength;
            }
            default -> throw new IllegalStateException("Unexpected padding");
        }
        return result;
    }

    private byte[] removePadding(byte[] data) {
        if (data.length == 0) {
            if (padding != PaddingType.ZEROS) {
                throw new IllegalArgumentException("Ciphertext must contain a padding block");
            }
            return data;
        }

        if (padding == PaddingType.ZEROS) {
            int newLength = data.length;
            while (newLength > 0 && data[newLength - 1] == 0) {
                newLength--;
            }
            return copyPrefix(data, newLength);
        }

        int paddingLength = data[data.length - 1] & 0xFF;
        checkPaddingLength(paddingLength, data.length);

        if (padding == PaddingType.ANSI_X923) {
            for (int i = data.length - paddingLength; i < data.length - 1; i++) {
                if (data[i] != 0) {
                    throw new IllegalArgumentException("Invalid ANSI X.923 padding");
                }
            }
        } else if (padding == PaddingType.PKCS7) {
            for (int i = data.length - paddingLength; i < data.length; i++) {
                if ((data[i] & 0xFF) != paddingLength) {
                    throw new IllegalArgumentException("Invalid PKCS7 padding");
                }
            }
        }
        return copyPrefix(data, data.length - paddingLength);
    }

    private void checkPaddingLength(int paddingLength, int dataLength) {
        if (paddingLength <= 0 || paddingLength > blockSize || paddingLength > dataLength) {
            throw new IllegalArgumentException("Invalid padding length");
        }
    }

    private byte[] copyPrefix(byte[] data, int length) {
        byte[] result = new byte[length];
        System.arraycopy(data, 0, result, 0, length);
        return result;
    }

    private byte[] getBlock(byte[] data, int blockIndex) {
        byte[] block = new byte[blockSize];
        System.arraycopy(data, blockIndex * blockSize, block, 0, blockSize);
        return block;
    }

    private void putBlock(byte[] destination, byte[] block, int blockIndex) {
        System.arraycopy(block, 0, destination, blockIndex * blockSize, blockSize);
    }

    private byte[] xor(byte[] first, byte[] second) {
        if (first.length != second.length) {
            throw new IllegalArgumentException("XOR operands must have equal length");
        }
        byte[] result = new byte[first.length];
        for (int i = 0; i < first.length; i++) {
            result[i] = (byte) (first[i] ^ second[i]);
        }
        return result;
    }

    private void checkBlockSize(byte[] block) {
        if (block == null || block.length != blockSize) {
            throw new IllegalStateException("Cipher returned a block of invalid size");
        }
    }

    private byte[] addUnsigned(byte[] initial, long valueToAdd) {
        byte[] result = initial.clone();
        long carry = valueToAdd;
        for (int i = result.length - 1; i >= 0 && carry != 0; i--) {
            long sum = (result[i] & 0xFFL) + (carry & 0xFFL);
            result[i] = (byte) sum;
            carry = (carry >>> 8) + (sum >>> 8);
        }
        return result;
    }

    private byte[] addScaledUnsigned(byte[] initial, byte[] delta, int multiplier) {
        byte[] result = new byte[initial.length];
        long carry = 0;
        for (int i = initial.length - 1; i >= 0; i--) {
            long value = (initial[i] & 0xFFL)
                    + (delta[i] & 0xFFL) * (long) multiplier
                    + carry;
            result[i] = (byte) value;
            carry = value >>> 8;
        }
        return result;
    }
}
