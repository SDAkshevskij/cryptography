package cryptolab4;

import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;

public final class PrimitiveRootService {
    public static final int MAXIMUM_MODULUS = 100_000;

    public List<Integer> findAll(int modulus) {
        if (modulus < 2 || modulus > MAXIMUM_MODULUS) {
            throw new IllegalArgumentException("Modulus must be in [2, 100000]");
        }
        if (!hasPrimitiveRoots(modulus)) {
            return List.of();
        }

        int phi = eulerPhi(modulus);
        List<Integer> phiFactors = distinctPrimeFactors(phi);
        int firstRoot = 1;
        if (modulus != 2) {
            for (int candidate = 2; candidate < modulus; candidate++) {
                if (isPrimitiveRoot(candidate, modulus, phi, phiFactors)) {
                    firstRoot = candidate;
                    break;
                }
            }
        }

        TreeSet<Integer> roots = new TreeSet<>();
        for (int exponent = 1; exponent <= phi; exponent++) {
            if (gcd(exponent, phi) == 1) {
                roots.add(modularPower(firstRoot, exponent, modulus));
            }
        }
        return List.copyOf(roots);
    }

    public int eulerPhi(int value) {
        if (value < 1) {
            throw new IllegalArgumentException("Value must be positive");
        }
        int result = value;
        int remaining = value;
        for (int prime = 2; prime * prime <= remaining; prime++) {
            if (remaining % prime == 0) {
                result -= result / prime;
                while (remaining % prime == 0) {
                    remaining /= prime;
                }
            }
        }
        if (remaining > 1) {
            result -= result / remaining;
        }
        return result;
    }

    private boolean hasPrimitiveRoots(int modulus) {
        if (modulus == 2 || modulus == 4) {
            return true;
        }
        int remaining = modulus;
        if (remaining % 2 == 0) {
            remaining /= 2;
        }
        if (remaining % 2 == 0) {
            return false;
        }
        int prime = smallestPrimeFactor(remaining);
        while (remaining % prime == 0) {
            remaining /= prime;
        }
        return remaining == 1 && prime % 2 == 1;
    }

    private boolean isPrimitiveRoot(int candidate, int modulus, int phi,
                                    List<Integer> phiFactors) {
        if (gcd(candidate, modulus) != 1 || modularPower(candidate, phi, modulus) != 1) {
            return false;
        }
        for (int prime : phiFactors) {
            if (modularPower(candidate, phi / prime, modulus) == 1) {
                return false;
            }
        }
        return true;
    }

    private List<Integer> distinctPrimeFactors(int value) {
        List<Integer> result = new ArrayList<>();
        int remaining = value;
        for (int prime = 2; prime * prime <= remaining; prime++) {
            if (remaining % prime == 0) {
                result.add(prime);
                while (remaining % prime == 0) {
                    remaining /= prime;
                }
            }
        }
        if (remaining > 1) {
            result.add(remaining);
        }
        return result;
    }

    private int smallestPrimeFactor(int value) {
        for (int factor = 2; factor * factor <= value; factor++) {
            if (value % factor == 0) {
                return factor;
            }
        }
        return value;
    }

    private int modularPower(int base, int exponent, int modulus) {
        long result = 1;
        long factor = base % modulus;
        int power = exponent;
        while (power > 0) {
            if ((power & 1) != 0) {
                result = result * factor % modulus;
            }
            factor = factor * factor % modulus;
            power >>>= 1;
        }
        return (int) result;
    }

    private int gcd(int first, int second) {
        int a = Math.abs(first);
        int b = Math.abs(second);
        while (b != 0) {
            int remainder = a % b;
            a = b;
            b = remainder;
        }
        return a;
    }
}
