package cryptolab2;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public class LabMain {
    public static void main(String[] args) {
        NumberTheoryService service = new NumberTheoryService();

        System.out.println("Legendre symbol (5/11): "
                + service.legendreSymbol(number(5), number(11)));
        System.out.println("Jacobi symbol (1001/9907): "
                + service.jacobiSymbol(number(1001), number(9907)));

        BigInteger first = number(252);
        BigInteger second = number(105);
        System.out.println("Euclidean gcd(252, 105): "
                + service.gcdEuclidean(first, second));
        System.out.println("Binary gcd(252, 105): "
                + service.gcdBinary(first, second));

        ExtendedGcdResult bezout = service.gcdExtended(first, second);
        System.out.println("Extended gcd: " + bezout.gcd()
                + " = 252 * " + bezout.firstCoefficient()
                + " + 105 * " + bezout.secondCoefficient());

        System.out.println("4^13 mod 497: "
                + service.modularPower(number(4), number(13), number(497)));

        BigInteger n = number(36);
        System.out.println("Euler phi(36), definition: "
                + service.eulerPhiByDefinition(n));
        System.out.println("Euler phi(36), factorization: "
                + service.eulerPhiByFactorization(n));
        System.out.println("Euler phi(36), Fourier transform: "
                + service.eulerPhiByFourier(n));
        System.out.println("Carmichael lambda(72): "
                + service.carmichaelFunction(number(72)));

        System.out.println("\nProbabilistic primality tests (minimum probability 0.999):");
        demonstratePrimalityTest("Fermat", new FermatPrimalityTest(service));
        demonstratePrimalityTest("Solovay-Strassen", new SolovayStrassenPrimalityTest(service));
        demonstratePrimalityTest("Miller-Rabin", new MillerRabinPrimalityTest(service));

        demonstrateRsa();
        demonstrateWienerAttack();
    }

    private static void demonstratePrimalityTest(String name, PrimalityTest test) {
        double probability = 0.999;
        System.out.println(name + ": 97 -> " + test.isProbablyPrime(number(97), probability)
                + ", 100 -> " + test.isProbablyPrime(number(100), probability));
    }

    private static void demonstrateRsa() {
        System.out.println("\nRSA demonstration:");
        RsaService rsa = new RsaService(
                RsaService.PrimalityTestType.MILLER_RABIN, 0.999, 32);
        byte[] original = "Simple RSA demonstration".getBytes(StandardCharsets.UTF_8);
        RsaService.EncryptedData encrypted = rsa.encrypt(original);
        byte[] decrypted = rsa.decrypt(encrypted);

        System.out.println("Public modulus n: " + rsa.getKeyPair().publicKey().modulus());
        System.out.println("Public exponent e: " + rsa.getKeyPair().publicKey().exponent());
        System.out.println("Encrypted blocks: " + encrypted.blocks());
        System.out.println("Decrypted text: " + new String(decrypted, StandardCharsets.UTF_8));
        System.out.println("Data restored correctly: " + Arrays.equals(original, decrypted));
    }

    private static void demonstrateWienerAttack() {
        System.out.println("\nWiener attack demonstration:");
        WienerVulnerableKeyGenerator generator =
                new WienerVulnerableKeyGenerator(0.999, 24);
        RsaService.KeyPair vulnerablePair = generator.generate();
        WienerAttackService.AttackResult result =
                new WienerAttackService().attack(vulnerablePair.publicKey());

        System.out.println("Vulnerable public key (e, n): ("
                + vulnerablePair.publicKey().exponent() + ", "
                + vulnerablePair.publicKey().modulus() + ")");
        System.out.println("Actual private exponent d: "
                + vulnerablePair.privateKey().exponent());
        System.out.println("Recovered private exponent d: " + result.privateExponent());
        System.out.println("Recovered Euler phi(n): " + result.eulerPhi());
        System.out.println("Computed convergents: " + result.convergents());
    }

    private static BigInteger number(long value) {
        return BigInteger.valueOf(value);
    }
}
