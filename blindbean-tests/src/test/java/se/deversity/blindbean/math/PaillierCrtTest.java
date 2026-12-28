package se.deversity.blindbean.math;

import se.deversity.blindbean.core.Ciphertext;
import se.deversity.blindbean.annotations.Scheme;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.math.BigInteger;
import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The opt-in CRT decryption ({@code -Dblindbean.paillier.crt=true}, #296).
 *
 * <p>It trades timing resistance for speed, so two things matter equally: it must return exactly what
 * the default formula returns, and it must stay off unless it was asked for by name.
 */
class PaillierCrtTest {

    private static final String PROPERTY = "blindbean.paillier.crt";

    @AfterEach
    void unset() {
        System.clearProperty(PROPERTY);
    }

    private static PaillierMath with(String property, PaillierKeyPair keys) {
        if (property == null) {
            System.clearProperty(PROPERTY);
        } else {
            System.setProperty(PROPERTY, property);
        }
        try {
            return new PaillierMath(keys);
        } finally {
            System.clearProperty(PROPERTY);
        }
    }

    @Test
    void itIsOffUnlessAskedForByName() {
        PaillierKeyPair keys = new PaillierKeyPair(512);
        for (String value : new String[] {null, "", "false", "1", "yes", "crt"}) {
            assertFalse(with(value, keys).usesCrt(), "property value: " + value);
        }
        assertTrue(with("true", keys).usesCrt());
        assertTrue(with("TRUE", keys).usesCrt());
    }

    @ParameterizedTest
    @ValueSource(ints = {512, 1024, 2048})
    void itReturnsExactlyWhatTheDefaultFormulaReturns(int bits) {
        PaillierKeyPair keys = new PaillierKeyPair(bits);
        PaillierMath safe = with(null, keys);
        PaillierMath fast = with("true", keys);
        assertTrue(fast.usesCrt());

        BigInteger max = keys.getN().shiftRight(1);
        Random random = new Random(0xC27L);
        List<BigInteger> edges = List.of(BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE.negate(), max, max.negate());
        for (BigInteger m : edges) {
            assertSameDecrypt(safe, fast, safe.encrypt(m), m);
        }
        for (int i = 0; i < 20; i++) {
            BigInteger a = new BigInteger(bits - 3, random);
            BigInteger b = new BigInteger(bits - 3, random).negate();
            // computed ciphertexts as well as fresh ones, in both directions between the two
            assertSameDecrypt(safe, fast, fast.add(safe.encrypt(a), fast.encrypt(b)), a.add(b));
            assertSameDecrypt(safe, fast, safe.subtract(fast.encrypt(b), safe.encrypt(b)), BigInteger.ZERO);
        }
    }

    private static void assertSameDecrypt(PaillierMath safe, PaillierMath fast, Ciphertext c, BigInteger expected) {
        assertEquals(expected, safe.decryptSigned(c));
        assertEquals(expected, fast.decryptSigned(c));
        assertEquals(safe.decrypt(c), fast.decrypt(c), "the raw residue must match as well");
    }

    @Test
    void itRefusesWhatTheDefaultRefuses() {
        PaillierKeyPair keys = new PaillierKeyPair(512);
        PaillierMath fast = with("true", keys);
        BigInteger[] primes = PaillierCrt.primes(keys.getN(), keys.getLambda());
        assertNotNull(primes);
        // A multiple of only one prime is a unit in the other half, so each half has to check.
        for (BigInteger bad : List.of(keys.getN(), primes[0], primes[1], primes[0].multiply(BigInteger.TEN))) {
            Ciphertext c = Ciphertext.fromBytes(bad.toByteArray(), Scheme.PAILLIER);
            assertThrows(IllegalArgumentException.class, () -> with(null, keys).decrypt(c));
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> fast.decrypt(c));
            assertTrue(e.getMessage().contains("not a Paillier ciphertext"), e.getMessage());
        }
    }

    @Test
    void primesThatCannotBeRecoveredFallBackInsteadOfGuessing() {
        // n = 7 * 13, lambda = lcm(6, 12) = 12: the two primes are too close to the gcd of 6 for
        // n / lambda to give it. No real key looks like this, and the answer must still not be wrong.
        assertNull(PaillierCrt.primes(BigInteger.valueOf(91), BigInteger.valueOf(12)));

        PaillierKeyPair keys = new PaillierKeyPair(512);
        BigInteger[] primes = PaillierCrt.primes(keys.getN(), keys.getLambda());
        assertNotNull(primes);
        // not assertEquals: a failure would print the key
        assertTrue(keys.getN().equals(primes[0].multiply(primes[1])), "the factors must multiply to n");
        assertNull(PaillierCrt.primes(keys.getN(), keys.getLambda().add(BigInteger.TWO)),
            "a lambda that does not belong to n must not produce factors");
    }
}
