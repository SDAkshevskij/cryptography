package cryptolab1;

public class LabMain {
    public static void main(String[] args) throws Exception {
        System.out.println("Cryptography laboratory work #1");
        System.out.println("Running DES demonstration...");
        DESDemo.main(args);

        System.out.println("\nRunning DEAL demonstration...");
        DEALDemo.main(args);

        System.out.println("\nAll demonstrations finished successfully.");
    }
}
