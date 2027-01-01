package se.deversity.blindbean.math;

import se.deversity.blindbean.annotations.Scheme;
import se.deversity.blindbean.core.Ciphertext;
import se.deversity.blindbean.core.KeyTag;

import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Bytes that are not a Paillier ciphertext must be refused, not decrypted to a number.
 *
 * <p>A ciphertext is a unit mod n². The one that matters in practice is the empty column: a
 * {@code VARCHAR NOT NULL DEFAULT ''} reads back as {@code ""}, which parses as the integer 0, and
 * {@code 0^lambda} runs through the decryption formula to a clean plaintext 0. An account that was
 * never written looked exactly like an account holding zero. Addition was worse: 0 absorbs, so
 * {@code add("", Enc(500))} stored a well-formed, correctly stamped ciphertext of 0 and the 500
 * was gone.
 */
class PaillierInvalidCiphertextTest {

    // 512-bit: test-only, for keygen speed.
    private final PaillierMath math = new PaillierMath(new PaillierKeyPair(512));

    /** Everything outside the ciphertext space, unstamped (legacy) and stamped with the right key. */
    private Map<String, Ciphertext> notCiphertexts() {
        BigInteger n = math.getKeyPair().getN();
        BigInteger n2 = math.getKeyPair().getN2();
        Map<String, Ciphertext> cases = new LinkedHashMap<>();
        cases.put("empty column", new Ciphertext("", Scheme.PAILLIER));
        cases.put("zero", new Ciphertext("00", Scheme.PAILLIER));
        cases.put("stamped zero", stamped(BigInteger.ZERO));
        cases.put("stamped n^2", stamped(n2));
        cases.put("stamped, wider than n^2", stamped(n2.shiftLeft(64).add(BigInteger.TWO)));
        cases.put("stamped multiple of n", stamped(n.multiply(BigInteger.valueOf(7))));
        return cases;
    }

    private Ciphertext stamped(BigInteger c) {
        return Ciphertext.fromBytes(KeyTag.wrap(math.keyTag(), c.toByteArray()), Scheme.PAILLIER);
    }

    @Test
    void decryptRefusesBytesThatAreNotACiphertext() {
        notCiphertexts().forEach((name, ct) -> {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> math.decrypt(ct), "decrypt accepted: " + name);
            assertTrue(e.getMessage().contains("not a Paillier ciphertext"), name + ": " + e.getMessage());
            assertThrows(IllegalArgumentException.class,
                () -> math.decryptSigned(ct), "decryptSigned accepted: " + name);
        });
    }

    @Test
    void theEmptyColumnMessageSaysWhatHappened() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
            () -> math.decrypt(new Ciphertext("", Scheme.PAILLIER)));
        assertTrue(e.getMessage().contains("empty"), e.getMessage());
    }

    @Test
    void arithmeticRefusesThemInEitherPositionInsteadOfAbsorbingTheOtherOperand() {
        Ciphertext good = math.encrypt(BigInteger.valueOf(500));
        notCiphertexts().forEach((name, bad) -> {
            // A multiple of n is only detectable with a gcd, which would cost more than the
            // addition itself; it survives add() and is refused by the decrypt that follows.
            if (name.equals("stamped multiple of n")) {
                Ciphertext sum = math.add(good, bad);
                assertThrows(IllegalArgumentException.class, () -> math.decrypt(sum), name);
                return;
            }
            assertThrows(IllegalArgumentException.class, () -> math.add(bad, good), "add, left: " + name);
            assertThrows(IllegalArgumentException.class, () -> math.add(good, bad), "add, right: " + name);
            assertThrows(IllegalArgumentException.class, () -> math.subtract(bad, good), "sub, left: " + name);
            assertThrows(IllegalArgumentException.class, () -> math.subtract(good, bad), "sub, right: " + name);
        });
    }

    @Test
    void subtractingANonInvertibleOperandSaysSoRatherThanNotInvertible() {
        Ciphertext bad = stamped(math.getKeyPair().getN().multiply(BigInteger.valueOf(7)));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
            () -> math.subtract(math.encrypt(BigInteger.ONE), bad));
        assertTrue(e.getMessage().contains("not a Paillier ciphertext"), e.getMessage());
    }

    @Test
    void theMessageNeverCarriesTheBytes() {
        BigInteger junk = math.getKeyPair().getN2().add(BigInteger.valueOf(123456789));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
            () -> math.decrypt(stamped(junk)));
        assertFalse(e.getMessage().contains(junk.toString()), e.getMessage());
        assertFalse(e.getMessage().contains(junk.toString(16)), e.getMessage());
    }

    @Test
    void anUnstampedLegacyCiphertextStillDecrypts() {
        // The refusals above must not take the legacy path with them.
        Ciphertext enveloped = math.encrypt(BigInteger.valueOf(42));
        Ciphertext legacy = Ciphertext.fromBytes(
            KeyTag.payloadOf(enveloped.getBytes()), Scheme.PAILLIER);
        assertEquals(BigInteger.valueOf(42), math.decryptSigned(legacy));
    }
}
