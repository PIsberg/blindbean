package se.deversity.blindbean.math;

import se.deversity.blindbean.core.Ciphertext;
import se.deversity.blindbean.core.KeyTag;
import se.deversity.blindbean.annotations.Scheme;

import java.math.BigInteger;
import java.security.SecureRandom;

import org.jspecify.annotations.Nullable;

import se.deversity.vibetags.annotations.AIExplain;
import se.deversity.vibetags.annotations.AIPerformance;
import se.deversity.vibetags.annotations.AISecure;
import se.deversity.vibetags.annotations.AIStrictExceptions;

@AISecure(aspect = "paillier-encryption")
@AIStrictExceptions
@AIPerformance(constraint = "Encryption/decryption are modPow-heavy over large BigIntegers — never introduce extra copies, unnecessary allocations, or redundant modular reductions on the hot path")
@AIExplain(AIExplain.ComplexityLevel.HIGH)
public class PaillierMath {

    /**
     * Per-operation logging, and therefore DEBUG only. An INFO line here would fire once per
     * encrypt, which is how a log stops being readable at exactly the throughput where it matters.
     *
     * <p>The plaintext {@code BigInteger} is in scope in most of these methods and never reaches a
     * log call. Only shapes go out: byte lengths, sign, scheme and key tag.
     */
    private static final System.Logger LOG = System.getLogger(PaillierMath.class.getName());

    /**
     * Set {@code -Dblindbean.paillier.crt=true} to decrypt modulo the secret primes: about 3.6x
     * faster, and off by default because its timing then depends on them. Only for a process where
     * nobody who can submit ciphertexts can also time their decryption. See {@link PaillierCrt}.
     *
     * <p>Read when an instance is created, so {@code BlindContext.init()} and {@code loadKeys()} pick
     * it up. Any value other than {@code true} means off.
     */
    static final String CRT_PROPERTY = "blindbean.paillier.crt";

    private final SecureRandom random = new SecureRandom();
    private final PaillierKeyPair keyPair;

    /** Null unless {@link #CRT_PROPERTY} asked for it: decryption then uses the default formula. */
    private final @Nullable PaillierCrt crt;

    /**
     * This key generation's fingerprint, stamped into every ciphertext it produces and checked on
     * every ciphertext it consumes. Derived once from the <em>public</em> modulus, so it costs one
     * SHA-256 per PaillierMath rather than anything on the hot path — the wrap/unwrap that remains
     * there is a 22-byte header copy against a modPow over a 1024-bit+ modulus.
     */
    private final byte[] keyTag;

    /**
     * Bounds of the balanced plaintext range, {@code [-(n-1)/2, (n-1)/2]}: the values
     * {@link #decryptSigned} can hand back, and so the only ones {@link #encrypt} accepts.
     * Computed once so the hot path pays two comparisons and no allocation.
     */
    private final BigInteger maxPlaintext;
    private final BigInteger minPlaintext;

    public PaillierMath(PaillierKeyPair keyPair) {
        this.keyPair = keyPair;
        this.keyTag = KeyTag.derive(keyPair.getN().toByteArray());
        this.maxPlaintext = keyPair.getN().shiftRight(1);
        this.minPlaintext = maxPlaintext.negate();
        this.crt = Boolean.getBoolean(CRT_PROPERTY) ? PaillierCrt.of(keyPair) : null;
        if (crt != null) {
            LOG.log(System.Logger.Level.INFO,
                "Paillier CRT decryption is on for keyTag {0} ({1}=true): faster, but decrypt timing depends "
                + "on the secret primes", hexTag(), CRT_PROPERTY);
        } else if (Boolean.getBoolean(CRT_PROPERTY)) {
            LOG.log(System.Logger.Level.WARNING,
                "{1}=true has no effect for keyTag {0}: its primes could not be recovered. Decrypting with "
                + "the default formula", hexTag(), CRT_PROPERTY);
        }
    }

    /** Whether this instance decrypts with {@link PaillierCrt}. For tests. */
    boolean usesCrt() {
        return crt != null;
    }

    public PaillierKeyPair getKeyPair() {
        return keyPair;
    }

    /** The key tag as hex, for logs. A digest of the public modulus, so it carries no secret. */
    private String hexTag() {
        StringBuilder sb = new StringBuilder(8);
        for (int i = 0; i < Math.min(4, keyTag.length); i++) {
            sb.append(String.format("%02x", keyTag[i]));
        }
        return sb.toString();
    }

    /** This key generation's fingerprint. A digest of the public modulus, not key material. */
    public byte[] keyTag() {
        return keyTag.clone();
    }

    /**
     * Encrypts {@code m}, which must lie in the balanced range {@code [-(n-1)/2, (n-1)/2]}.
     *
     * @throws IllegalArgumentException if {@code m} is outside that range. Paillier's plaintext
     *         space is Z_n, so a wider value used to be reduced mod n without a word and decrypt
     *         to a plausible wrong number. The upper half of [0, n) is refused as well, because
     *         every signed decode and every key rotation reads it as negative.
     */
    public Ciphertext encrypt(BigInteger m) {
        requireRepresentable(m);
        BigInteger n = keyPair.getN();
        BigInteger r;
        do {
            r = new BigInteger(n.bitLength(), random);
            // Paillier IND-CPA needs the blinding r in Z_n*: reject r outside (0, n) or one sharing a
            // factor with n. The gcd is asymptotically cheaper than the r^n modPow below, and for a
            // 2048-bit modulus a non-coprime draw is a ~2^-1000 event, so the loop exits first try.
        } while (r.compareTo(n) >= 0 || r.signum() <= 0 || !r.gcd(n).equals(BigInteger.ONE));

        // c = g^m * r^n mod n^2.
        //
        // With g = n+1 (see PaillierKeyPair) the g^m term needs no modPow at all: by the
        // binomial theorem (1+n)^m = 1 + m*n + C(m,2)n^2 + ... and every term from k>=2
        // carries an n^2 factor, so modulo n^2 it collapses to (1 + m*n). That identity holds
        // for EVERY integer m — negative m included, since (1+m*n) mod n^2 is periodic in m
        // with period n exactly as g^m is — so one multiply-add-reduce replaces a full modular
        // exponentiation over a 2n-bit modulus. Encryption previously paid two modPows of
        // roughly equal cost; this removes one of them.
        //
        // Only the g^m term is affected. The random blinding r^n — the part that provides
        // Paillier's semantic security — keeps its modPow untouched, and the resulting c is the
        // identical value, so ciphertexts stay byte-for-byte compatible with the old path.
        BigInteger n2 = keyPair.getN2();
        BigInteger gm = m.multiply(n).add(BigInteger.ONE).mod(n2);
        BigInteger rn = r.modPow(n, n2);
        BigInteger c = gm.multiply(rn).mod(n2);

        Ciphertext out = Ciphertext.fromBytes(KeyTag.wrap(keyTag, c.toByteArray()), Scheme.PAILLIER);

        // Bit length of the *plaintext*, not the plaintext. It bounds how large the value was
        // without disclosing it, which is what makes an encoding bug (a value far wider than the
        // field should hold) visible in a log without the log becoming the leak.
        //
        // Guarded, and using sizeInBytes() rather than getBytes().length: getBytes() parses the
        // whole hex string into a fresh array, so an unguarded call would have charged every
        // encrypt for a log line nobody asked for. sizeInBytes() is hexData.length()/2.
        if (LOG.isLoggable(System.Logger.Level.DEBUG)) {
            LOG.log(System.Logger.Level.DEBUG,
                "Paillier encrypt: plaintext {0} bits, sign {1}, ciphertext {2} bytes, keyTag {3}",
                m.bitLength(), m.signum(), out.sizeInBytes(), hexTag());
        }
        return out;
    }

    /**
     * Decrypts to the raw residue in [0, n). Use {@link #decryptSigned} for numbers.
     *
     * @throws IllegalArgumentException if {@code c} is of another scheme, or is not a Paillier
     *         ciphertext at all (an empty column, zero, or a value outside the ciphertext space)
     * @throws se.deversity.blindbean.core.WrongKeyException if it was encrypted under other keys
     */
    public BigInteger decrypt(Ciphertext c) {
        if (c.scheme() != Scheme.PAILLIER) {
            throw new IllegalArgumentException(
                "PaillierMath.decrypt requires a PAILLIER ciphertext, got " + c.scheme());
        }
        // Refuse a ciphertext from another key generation. Nothing below would fail on one:
        // c^lambda = 1 (mod n) holds for any c coprime to n, so L() divides exactly and the
        // wrong key yields a plausible wrong plaintext rather than an error.
        BigInteger cipher = cipherValue(c, "decrypt this ciphertext");
        BigInteger plain = crt != null ? crt.decrypt(cipher) : decryptModN2(cipher);
        if (plain == null) {
            throw notACiphertext("decrypt this ciphertext", "the value shares a factor with the modulus", null);
        }
        if (LOG.isLoggable(System.Logger.Level.DEBUG)) {
            LOG.log(System.Logger.Level.DEBUG,
                "Paillier decrypt: ciphertext {0} bytes, residue {1} bits, keyTag {2}",
                c.sizeInBytes(), plain.bitLength(), hexTag());
        }
        return plain;
    }

    /**
     * Decrypts to a <em>signed</em> value.
     *
     * <p>Paillier's plaintext space is Z_n, so {@link #decrypt} returns a residue in [0, n) —
     * meaning a negative number comes back as {@code n - |m|}, a several-hundred-digit positive
     * integer. Every numeric type has to undo that, or -5 decrypts as nonsense: the balanced
     * representation treats residues above n/2 as negative, which is the convention the additive
     * homomorphism is consistent with (encrypt(-5) then add 7 still gives 2).
     *
     * <p>Only meaningful for values that are genuinely numbers. Strings and byte blobs are encoded
     * as unsigned magnitudes and must use {@link #decrypt}, or a blob whose leading bit is set would
     * be read as a negative number.
     */
    public BigInteger decryptSigned(Ciphertext c) {
        BigInteger m = decrypt(c);
        BigInteger n = keyPair.getN();
        boolean negative = m.compareTo(n.shiftRight(1)) > 0;

        // Whether the balanced representation fired is the single most useful fact about a signed
        // decode, and it is a boolean, not the value. A run where this is never true on data known
        // to contain negatives is the signature of the residue bug this method exists to fix.
        LOG.log(System.Logger.Level.DEBUG, "Paillier signed decode: negative={0}", negative);
        return negative ? m.subtract(n) : m;
    }

    public Ciphertext add(Ciphertext a, Ciphertext b) {
        if (a.scheme() != Scheme.PAILLIER || b.scheme() != Scheme.PAILLIER) {
            throw new IllegalArgumentException(
                "PaillierMath.add requires PAILLIER ciphertexts, got "
                + a.scheme() + " and " + b.scheme());
        }
        BigInteger numA = cipherValue(a, "add this ciphertext");
        BigInteger numB = cipherValue(b, "add this ciphertext");

        // Addition in Paillier is multiplication of ciphertexts mod n^2
        BigInteger result = numA.multiply(numB).mod(keyPair.getN2());
        return Ciphertext.fromBytes(KeyTag.wrap(keyTag, result.toByteArray()), Scheme.PAILLIER);
    }

    public Ciphertext subtract(Ciphertext a, Ciphertext b) {
        if (a.scheme() != Scheme.PAILLIER || b.scheme() != Scheme.PAILLIER) {
            throw new IllegalArgumentException(
                "PaillierMath.subtract requires PAILLIER ciphertexts, got "
                + a.scheme() + " and " + b.scheme());
        }
        BigInteger numA = cipherValue(a, "subtract this ciphertext");
        BigInteger numB = cipherValue(b, "subtract this ciphertext");

        // Subtraction in Paillier is multiplication by the modular inverse mod n^2
        BigInteger inverseB;
        try {
            inverseB = numB.modInverse(keyPair.getN2());
        } catch (ArithmeticException notInvertible) {
            throw notACiphertext("subtract this ciphertext", "the value shares a factor with the modulus", notInvertible);
        }
        BigInteger result = numA.multiply(inverseB).mod(keyPair.getN2());
        return Ciphertext.fromBytes(KeyTag.wrap(keyTag, result.toByteArray()), Scheme.PAILLIER);
    }

    /**
     * Refuses a plaintext the modulus cannot carry. The message gives sizes only, never the value.
     *
     * <p>The string and {@code byte[]} encoders were the common way in: their UTF-8 bytes become one
     * integer, so at the 2048-bit default anything past about 255 bytes wrapped mod n and came back
     * from decrypt as unrelated bytes.
     */
    private void requireRepresentable(BigInteger m) {
        if (m.compareTo(maxPlaintext) > 0 || m.compareTo(minPlaintext) < 0) {
            int modulusBits = keyPair.getN().bitLength();
            throw new IllegalArgumentException(
                "Paillier plaintext of " + m.bitLength() + " bits does not fit this " + modulusBits
                + "-bit modulus: it carries values in [-(n-1)/2, (n-1)/2], at most "
                + (modulusBits - 1) + " bits of magnitude. Encrypting it would reduce it mod n and "
                + "decrypt to a different value. A String or byte[] field holds at most "
                + (modulusBits - 3) / 8 + " bytes; split larger values, or use a larger modulus.");
        }
    }

    /** The default decryption: m = L(c^lambda mod n^2) * mu mod n. Null if c shares a factor with n. */
    private @Nullable BigInteger decryptModN2(BigInteger cipher) {
        BigInteger u = cipher.modPow(keyPair.getLambda(), keyPair.getN2());
        // c^lambda = 1 (mod n) for every unit c, so L()'s division is exact for every real
        // ciphertext. A remainder means c shares a factor with n: not something encrypt() produced.
        BigInteger[] l = u.subtract(BigInteger.ONE).divideAndRemainder(keyPair.getN());
        return l[1].signum() != 0 ? null : l[0].multiply(keyPair.getMu()).mod(keyPair.getN());
    }

    /**
     * The ciphertext as an integer, refusing one outside {@code [1, n^2)}.
     *
     * <p>0 is the value that matters: it is what an empty column parses to, and every formula here
     * accepts it. {@code 0^lambda} decrypts to a clean 0, and 0 times anything is 0, so adding to an
     * empty column discarded the other operand and stored a correctly stamped ciphertext of 0.
     *
     * <p>One comparison per operand. A multiple of n is also not a ciphertext, but finding it here
     * would take a gcd; {@link #decrypt} and {@link #subtract} detect it for free instead.
     */
    private BigInteger cipherValue(Ciphertext c, String operation) {
        byte[] payload = unwrap(c, operation);
        if (payload.length == 0) {
            throw notACiphertext(operation, "the stored value is empty. An empty string is not null: "
                + "store null for \"no value\", which every generated method skips or returns as null", null);
        }
        // An unsigned magnitude: parse with signum 1.
        BigInteger value = new BigInteger(1, payload);
        if (value.signum() == 0) {
            throw notACiphertext(operation, "the value is zero", null);
        }
        if (value.compareTo(keyPair.getN2()) >= 0) {
            throw notACiphertext(operation, "the value is " + value.bitLength() + " bits, wider than this key's "
                + keyPair.getN2().bitLength() + "-bit ciphertext space", null);
        }
        return value;
    }

    /** Sizes and reasons only: the bytes came from a datastore and may be anything. */
    private static IllegalArgumentException notACiphertext(String operation, String reason, @Nullable Throwable cause) {
        return new IllegalArgumentException(
            "Cannot " + operation + ": it is not a Paillier ciphertext for this key (" + reason + ").", cause);
    }

    /**
     * Strips the key-generation header, refusing a ciphertext stamped with a different generation.
     * An unstamped (pre-{@link KeyTag}) payload is accepted as legacy and returned whole.
     */
    private byte[] unwrap(Ciphertext c, String operation) {
        return KeyTag.verifyAndUnwrap(c.getBytes(), keyTag, operation);
    }
}
