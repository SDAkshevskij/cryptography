package cryptolab4;

import java.util.HexFormat;
import java.util.List;

public class LabMain {
    public static void main(String[] args) throws Exception {
        int modulus = args.length == 0 ? 29 : Integer.parseInt(args[0]);
        PrimitiveRootService rootsService = new PrimitiveRootService();
        List<Integer> roots = rootsService.findAll(modulus);
        System.out.println("Primitive roots modulo " + modulus + ":");
        System.out.println(roots);
        System.out.println("Count: " + roots.size());

        ProcessDiffieHellman protocol = new ProcessDiffieHellman();
        byte[] desKey = protocol.exchangeKey(8);
        byte[] rijndaelKey = protocol.exchangeKey(32);
        System.out.println("\nDES key shared by two processes:");
        System.out.println(HexFormat.of().formatHex(desKey).toUpperCase());
        System.out.println("Rijndael-256 key shared by two processes:");
        System.out.println(HexFormat.of().formatHex(rijndaelKey).toUpperCase());
    }
}
