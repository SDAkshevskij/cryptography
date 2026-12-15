package cryptolab4;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.math.BigInteger;

public class DiffieHellmanParticipant {
    public static void main(String[] args) throws Exception {
        int keyLength = Integer.parseInt(args[0]);
        DiffieHellmanService service = new DiffieHellmanService();
        BigInteger privateValue = service.generatePrivateValue();
        BigInteger publicValue = service.createPublicValue(privateValue);
        System.out.println(publicValue.toString(16));
        System.out.flush();

        BufferedReader input = new BufferedReader(new InputStreamReader(System.in));
        BigInteger peerPublicValue = new BigInteger(input.readLine(), 16);
        BigInteger sharedSecret = service.createSharedSecret(peerPublicValue, privateValue);
        System.out.println(toHex(service.deriveKey(sharedSecret, keyLength)));
        System.out.flush();
    }

    private static String toHex(byte[] value) {
        StringBuilder result = new StringBuilder();
        for (byte current : value) {
            result.append(String.format("%02X", current & 0xFF));
        }
        return result.toString();
    }
}
