package cryptolab1;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Random;
import java.util.Set;
import java.util.stream.Stream;

final class DemoUtils {
    private static final Random RANDOM = new Random();
    private static final Set<String> AUDIO_EXTENSIONS = Set.of(
            "aac", "flac", "m4a", "mp3", "ogg", "wav");

    private DemoUtils() {
    }

    static byte[] randomBytes(int size) {
        byte[] result = new byte[size];
        RANDOM.nextBytes(result);
        return result;
    }

    static SymmetricCipherContext createContext(ISymmetricCipher cipher,
                                                byte[] key,
                                                EncryptionMode mode) {
        if (mode == EncryptionMode.ECB) {
            return new SymmetricCipherContext(cipher, key, mode, PaddingType.PKCS7);
        }

        byte[] iv = randomBytes(cipher.getBlockSize());

        if (mode == EncryptionMode.RANDOM_DELTA) {
            byte[] delta = randomBytes(cipher.getBlockSize());
            return new SymmetricCipherContext(
                    cipher, key, mode, PaddingType.PKCS7, iv, delta);
        }

        return new SymmetricCipherContext(cipher, key, mode, PaddingType.PKCS7, iv);
    }

    static void testRandomData(String algorithmName,
                               CipherFactory factory,
                               byte[] key) {
        int[] sizes = {17, 100, 1027};

        System.out.println("\n=== " + algorithmName + ": random byte arrays ===");
        for (EncryptionMode mode : EncryptionMode.values()) {
            for (int size : sizes) {
                byte[] original = randomBytes(size);
                SymmetricCipherContext context = createContext(factory.create(), key, mode);
                byte[] encrypted = context.encryptAsync(original).join();
                byte[] decrypted = context.decryptAsync(encrypted).join();

                if (!Arrays.equals(original, decrypted)) {
                    throw new IllegalStateException(
                            algorithmName + " failed in " + mode + ", size=" + size);
                }

                System.out.println(mode + ", " + size + " bytes: OK");
            }
        }
    }

    static void testFiles(String algorithmName,
                          CipherFactory factory,
                          byte[] key,
                          String resultFolder) throws IOException {
        Path sampleDirectory = Path.of("samples");
        List<Path> inputFiles;
        try (Stream<Path> paths = Files.list(sampleDirectory)) {
            inputFiles = paths
                    .filter(Files::isRegularFile)
                    .filter(path -> !isAudioFile(path))
                    .sorted()
                    .toList();
        }
        Path resultDirectory = Path.of(resultFolder);
        Files.createDirectories(resultDirectory);

        System.out.println("\n=== " + algorithmName + ": files ===");
        for (Path input : inputFiles) {
            for (EncryptionMode mode : EncryptionMode.values()) {
                SymmetricCipherContext context = createContext(factory.create(), key, mode);
                String shortName = input.getFileName().toString();
                Path encrypted = resultDirectory.resolve(shortName + "." + mode + ".encrypted");
                Path decrypted = resultDirectory.resolve(shortName + "." + mode + ".decrypted");

                context.encryptAsync(input.toString(), encrypted.toString()).join();
                context.decryptAsync(encrypted.toString(), decrypted.toString()).join();

                byte[] originalBytes = Files.readAllBytes(input);
                byte[] decryptedBytes = Files.readAllBytes(decrypted);
                if (!Arrays.equals(originalBytes, decryptedBytes)) {
                    throw new IllegalStateException(
                            algorithmName + " file test failed: " + input + ", " + mode);
                }

                System.out.println(shortName + ", " + mode + ": OK");
            }
        }
    }

    private static boolean isAudioFile(Path path) {
        String fileName = path.getFileName().toString().toLowerCase(Locale.ROOT);
        int extensionStart = fileName.lastIndexOf('.');
        if (extensionStart < 0 || extensionStart == fileName.length() - 1) {
            return false;
        }
        return AUDIO_EXTENSIONS.contains(fileName.substring(extensionStart + 1));
    }

    interface CipherFactory {
        ISymmetricCipher create();
    }
}
