package cryptolab4;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.file.Path;
import java.util.HexFormat;

public final class ProcessDiffieHellman {
    public byte[] exchangeKey(int keyLength) throws Exception {
        if (keyLength != 8 && keyLength != 16 && keyLength != 24 && keyLength != 32) {
            throw new IllegalArgumentException("Key length must be 8, 16, 24 or 32 bytes");
        }
        Process first = startParticipant(keyLength);
        Process second = startParticipant(keyLength);

        BufferedReader firstOutput = new BufferedReader(
                new InputStreamReader(first.getInputStream()));
        BufferedReader secondOutput = new BufferedReader(
                new InputStreamReader(second.getInputStream()));
        BufferedWriter firstInput = new BufferedWriter(
                new OutputStreamWriter(first.getOutputStream()));
        BufferedWriter secondInput = new BufferedWriter(
                new OutputStreamWriter(second.getOutputStream()));

        String firstPublic = requireLine(firstOutput);
        String secondPublic = requireLine(secondOutput);
        sendLine(firstInput, secondPublic);
        sendLine(secondInput, firstPublic);

        byte[] firstKey = HexFormat.of().parseHex(requireLine(firstOutput));
        byte[] secondKey = HexFormat.of().parseHex(requireLine(secondOutput));
        int firstExit = first.waitFor();
        int secondExit = second.waitFor();
        if (firstExit != 0 || secondExit != 0 || !java.util.Arrays.equals(firstKey, secondKey)) {
            throw new IllegalStateException("Diffie-Hellman exchange failed");
        }
        return firstKey;
    }

    private Process startParticipant(int keyLength) throws Exception {
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        String classPath = System.getProperty("java.class.path");
        return new ProcessBuilder(java, "-cp", classPath,
                DiffieHellmanParticipant.class.getName(), Integer.toString(keyLength)).start();
    }

    private String requireLine(BufferedReader reader) throws Exception {
        String value = reader.readLine();
        if (value == null) {
            throw new IllegalStateException("Participant stopped unexpectedly");
        }
        return value;
    }

    private void sendLine(BufferedWriter writer, String value) throws Exception {
        writer.write(value);
        writer.newLine();
        writer.flush();
    }
}
