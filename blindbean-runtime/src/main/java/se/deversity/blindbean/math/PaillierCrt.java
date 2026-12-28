package se.deversity.blindbean.math;

import java.math.BigInteger;

import org.jspecify.annotations.Nullable;

import se.deversity.vibetags.annotations.AIPrivacy;

/**
 * Paillier decryption modulo p² and q² instead of n², about 3.6x less work.
 *
 * <p>Used only when {@link PaillierMath#CRT_PROPERTY} asks for it. The moduli here are the secret
 * primes, and {@code BigInteger.modPow} is not constant-time, so an attacker who can choose
 * ciphertexts and time their decryption precisely can work towards the factors of n (Brumley and
 * Boneh, 2003). The default formula runs modulo n², which is public.
 *
 * <p>Derived in memory from {@code n} and {@code lambda}, so the serialized key format is unchanged.
 * Immutable. The rationale and measurements are in
 * {@code load-tests/results/0.2.0/paillier-decrypt-crt.md}.
 */
@AIPrivacy(reason = "Holds the primes p and q, which break the key outright: never log them, never add a toString, and never turn this into a record, whose generated toString would print them")
final class PaillierCrt {

    /** One prime's half of the work. */
    private static final class Half {
        private final BigInteger prime;
        private final BigInteger square;
        private final BigInteger exponent;
        /** L(g^(p-1) mod p²)⁻¹ mod p, the counterpart of mu. */
        private final BigInteger h;

        Half(BigInteger prime, BigInteger g) {
            this.prime = prime;
            this.square = prime.multiply(prime);
            this.exponent = prime.subtract(BigInteger.ONE);
            this.h = g.modPow(exponent, square).subtract(BigInteger.ONE).divide(prime).modInverse(prime);
        }

        /** The plaintext mod this prime, or null if {@code c} is a multiple of it. */
        @Nullable BigInteger decrypt(BigInteger c) {
            BigInteger[] l = c.mod(square).modPow(exponent, square).subtract(BigInteger.ONE).divideAndRemainder(prime);
            return l[1].signum() != 0 ? null : l[0].multiply(h).mod(prime);
        }
    }

    private final Half p;
    private final Half q;
    private final BigInteger qInverse;

    private PaillierCrt(BigInteger p, BigInteger q, BigInteger g) {
        this.p = new Half(p, g);
        this.q = new Half(q, g);
        this.qInverse = q.modInverse(p);
    }

    /** The CRT form of a key pair, or null if its primes cannot be recovered. */
    static @Nullable PaillierCrt of(PaillierKeyPair keys) {
        BigInteger[] primes = primes(keys.getN(), keys.getLambda());
        return primes == null ? null : new PaillierCrt(primes[0], primes[1], keys.getG());
    }

    /**
     * Factors n given lambda = lcm(p-1, q-1), or null if that does not work out.
     *
     * <p>phi(n) = lambda * gcd(p-1, q-1), and since phi(n) is only slightly below n, the gcd is
     * n / lambda rounded down unless it is about as large as the primes themselves. Then
     * p + q = n - phi(n) + 1, and p and q are the roots of x² - (p+q)x + n. The product is checked,
     * so a pair that comes back is right.
     */
    static BigInteger @Nullable [] primes(BigInteger n, BigInteger lambda) {
        if (lambda.signum() <= 0) return null;
        BigInteger phi = lambda.multiply(n.divide(lambda));
        BigInteger sum = n.subtract(phi).add(BigInteger.ONE);
        BigInteger discriminant = sum.multiply(sum).subtract(n.shiftLeft(2));
        if (discriminant.signum() <= 0) return null;
        BigInteger root = discriminant.sqrt();
        BigInteger p = sum.add(root).shiftRight(1);
        BigInteger q = sum.subtract(root).shiftRight(1);
        boolean factored = q.compareTo(BigInteger.ONE) > 0 && p.multiply(q).equals(n);
        return factored ? new BigInteger[] {p, q} : null;
    }

    /** The plaintext residue in [0, n), or null if {@code c} shares a factor with n. */
    @Nullable BigInteger decrypt(BigInteger c) {
        BigInteger mp = p.decrypt(c);
        BigInteger mq = q.decrypt(c);
        if (mp == null || mq == null) return null;
        // Garner: the unique m in [0, pq) with m = mp (mod p) and m = mq (mod q)
        return mp.subtract(mq).multiply(qInverse).mod(p.prime).multiply(q.prime).add(mq);
    }
}
