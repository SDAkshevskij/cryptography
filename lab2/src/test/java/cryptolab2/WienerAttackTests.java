package cryptolab2;

import java.math.BigInteger;

public class WienerAttackTests {
    private static final NumberTheoryService NUMBER_THEORY = new NumberTheoryService();
    private static final WienerAttackService ATTACK = new WienerAttackService();
    private static int passed;

    public static void main(String[] args) {
        testKnownVulnerableKey();
        testGeneratedVulnerableKeys();
        testRecoveredExponentDecrypts();
        testSafeKeyIsRejected();
        testInvalidArguments();

        System.out.println("ALL WIENER ATTACK TESTS PASSED: " + passed);
    }

    private static void testKnownVulnerableKey() {
        RsaService.PublicKey publicKey = new RsaService.PublicKey(n(90_581), n(17_993));
        WienerAttackService.AttackResult result = ATTACK.attack(publicKey);

        assertEquals(n(5), result.privateExponent(), "Known Wiener private exponent");
        assertEquals(n(89_964), result.eulerPhi(), "Known Wiener Euler phi");
        assertTrue(result.convergents().contains(
                        new WienerAttackService.Convergent(n(1), n(5))),
                "Known Wiener convergent 1/5");
        assertThrowsUnsupported(
                () -> result.convergents().add(
                        new WienerAttackService.Convergent(n(1), n(1))),
                "Wiener convergent collection is immutable");
    }

    private static void testGeneratedVulnerableKeys() {
        WienerVulnerableKeyGenerator generator =
                new WienerVulnerableKeyGenerator(0.999, 20);

        for (int i = 0; i < 5; i++) {
            RsaService.KeyPair pair = generator.generate();
            WienerAttackService.AttackResult result = ATTACK.attack(pair.publicKey());
            assertEquals(pair.privateKey().exponent(), result.privateExponent(),
                    "Generated vulnerable key d, iteration " + i);

            BigInteger relation = pair.publicKey().exponent()
                    .multiply(result.privateExponent())
                    .subtract(BigInteger.ONE)
                    .mod(result.eulerPhi());
            assertEquals(BigInteger.ZERO, relation,
                    "Recovered Euler phi validates ed = 1, iteration " + i);
        }
    }

    private static void testRecoveredExponentDecrypts() {
        RsaService.KeyPair pair =
                new WienerVulnerableKeyGenerator(0.999, 20).generate();
        WienerAttackService.AttackResult result = ATTACK.attack(pair.publicKey());
        BigInteger message = n(12_345);
        BigInteger encrypted = NUMBER_THEORY.modularPower(
                message, pair.publicKey().exponent(), pair.publicKey().modulus());
        BigInteger decrypted = NUMBER_THEORY.modularPower(
                encrypted, result.privateExponent(), pair.publicKey().modulus());
        assertEquals(message, decrypted, "Recovered exponent decrypts RSA value");
    }

    private static void testSafeKeyIsRejected() {
        RsaService safeService = new RsaService(
                RsaService.PrimalityTestType.MILLER_RABIN, 0.999, 24);
        assertThrowsIllegalArgument(
                () -> ATTACK.attack(safeService.getKeyPair().publicKey()),
                "Wiener-safe key is rejected");
    }

    private static void testInvalidArguments() {
        assertThrowsIllegalArgument(
                () -> ATTACK.attack(new RsaService.PublicKey(n(55), n(55))),
                "Invalid public exponent is rejected");
        assertThrowsIllegalArgument(
                () -> new WienerVulnerableKeyGenerator(0.49, 20),
                "Vulnerable generator probability validation");
        assertThrowsIllegalArgument(
                () -> new WienerVulnerableKeyGenerator(0.99, 15),
                "Vulnerable generator bit length validation");
    }

    private static BigInteger n(long value) {
        return BigInteger.valueOf(value);
    }

    private static void assertEquals(Object expected, Object actual, String name) {
        if (!expected.equals(actual)) {
            throw new AssertionError(name + ": expected=" + expected + ", actual=" + actual);
        }
        passed++;
        System.out.println("[OK] " + name);
    }

    private static void assertTrue(boolean value, String name) {
        if (!value) {
            throw new AssertionError(name + ": expected true");
        }
        passed++;
        System.out.println("[OK] " + name);
    }

    private static void assertThrowsIllegalArgument(Runnable action, String name) {
        try {
            action.run();
        } catch (IllegalArgumentException expected) {
            passed++;
            System.out.println("[OK] " + name);
            return;
        }
        throw new AssertionError(name + ": expected IllegalArgumentException");
    }

    private static void assertThrowsUnsupported(Runnable action, String name) {
        try {
            action.run();
        } catch (UnsupportedOperationException expected) {
            passed++;
            System.out.println("[OK] " + name);
            return;
        }
        throw new AssertionError(name + ": expected UnsupportedOperationException");
    }
}
