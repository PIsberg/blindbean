package se.deversity.blindbean.fhe;

import se.deversity.blindbean.context.BlindContext;
import se.deversity.blindbean.core.Ciphertext;
import se.deversity.blindbean.annotations.Scheme;
import se.deversity.blindbean.math.BlindMath;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CKKS operations on ciphertexts that have been multiplied a different number of times.
 *
 * <p>A CKKS multiply rescales, which drops the product to a smaller modulus and leaves it at a
 * slightly different scale. SEAL refuses to combine two ciphertexts unless both match, so every
 * operation after the first multiply failed with "fhe_add returned NULL" when its other operand
 * was fresh, and the generated {@code addX(double)} and {@code mulX(double)} always encrypt a fresh
 * one: {@code price * 1.25 + 5} could not be computed.
 */
@Tag("native")
class CkksDepthTest {

    private static final double TOL = 1e-3;

    @BeforeEach
    void setup() {
        BlindContext.initCkks(8192, Math.pow(2, 40));
    }

    @AfterEach
    void teardown() {
        BlindContext.clear();
    }

    private static Ciphertext enc(double... values) {
        FheContext ctx = BlindContext.getFheContext();
        try (var ct = new FheCiphertextNative(ctx.encryptDoubleArray(values), ctx)) {
            return ct.toBlindCiphertext();
        }
    }

    private static double[] dec(Ciphertext c) {
        FheContext ctx = BlindContext.getFheContext();
        try (var ct = FheCiphertextNative.fromBlindCiphertext(ctx, c)) {
            return ctx.decryptDoubleArray(ct.handle());
        }
    }

    @Test
    void aProductTakesAFreshAddendOnEitherSide() {
        Ciphertext product = BlindMath.multiply(enc(100.0, -8.0), enc(1.25, 0.5));

        double[] right = dec(BlindMath.add(product, enc(5.0, 1.0)));
        assertEquals(130.0, right[0], TOL);
        assertEquals(-3.0, right[1], TOL);

        double[] left = dec(BlindMath.add(enc(5.0, 1.0), product));
        assertEquals(130.0, left[0], TOL);
        assertEquals(-3.0, left[1], TOL);
    }

    @Test
    void subtractionKeepsItsSignWhicheverOperandIsTheProduct() {
        Ciphertext product = BlindMath.multiply(enc(100.0), enc(1.25));
        assertEquals(120.0, dec(BlindMath.subtract(product, enc(5.0)))[0], TOL);
        assertEquals(-120.0, dec(BlindMath.subtract(enc(5.0), product))[0], TOL);
    }

    @Test
    void aProductTakesAFreshFactorOnEitherSide() {
        Ciphertext product = BlindMath.multiply(enc(3.0), enc(4.0));
        assertEquals(60.0, dec(BlindMath.multiply(product, enc(5.0)))[0], TOL);
        assertEquals(60.0, dec(BlindMath.multiply(enc(5.0), product))[0], TOL);
    }

    @Test
    void differentRoutesToTheSameDepthStillAdd() {
        // (a*b)*(c*d) and (a*b)*c end at the same level; their scales must agree as well, or SEAL
        // rejects the sum with "scale mismatch".
        Ciphertext ab = BlindMath.multiply(enc(2.0), enc(3.0));
        Ciphertext cd = BlindMath.multiply(enc(4.0), enc(5.0));
        Ciphertext four = BlindMath.multiply(ab, cd);            // 120
        Ciphertext three = BlindMath.multiply(ab, enc(4.0));     // 24
        assertEquals(144.0, dec(BlindMath.add(four, three))[0], TOL);
        // and a depth-2 product with a fresh value, two levels apart
        assertEquals(121.0, dec(BlindMath.add(four, enc(1.0)))[0], TOL);
        assertEquals(126.0, dec(BlindMath.add(four, ab))[0], TOL);
    }

    @Test
    void aligningDoesNotCostPrecision() {
        // Relabelling the scale instead of correcting it is the common shortcut, and it is off by
        // the relative distance between 2^40 and the rescaling prime. On a value this size that
        // error would be visible; the operands must be brought to the same scale, not declared so.
        Ciphertext product = BlindMath.multiply(enc(100_000.0), enc(1.0));
        assertEquals(200_000.0, dec(BlindMath.add(product, enc(100_000.0)))[0], 0.01);
    }

    @Test
    void theOperandsAreLeftUntouched() {
        Ciphertext product = BlindMath.multiply(enc(3.0), enc(4.0));
        FheContext ctx = BlindContext.getFheContext();
        try (var p = FheCiphertextNative.fromBlindCiphertext(ctx, product);
             var fresh = new FheCiphertextNative(ctx.encryptDouble(5.0), ctx)) {
            byte[] before = fresh.serialize();
            try (var sum = new FheCiphertextNative(ctx.add(p.handle(), fresh.handle()), ctx)) {
                assertEquals(17.0, ctx.decryptDouble(sum.handle()), TOL);
            }
            org.junit.jupiter.api.Assertions.assertArrayEquals(before, fresh.serialize(),
                "aligning must work on a copy, never on the caller's ciphertext");
        }
    }

    @Test
    void aThirdChainedMultiplyIsRefusedWithTheReason() {
        Ciphertext two = BlindMath.multiply(BlindMath.multiply(enc(2.0), enc(2.0)), enc(2.0));
        assertEquals(8.0, dec(two)[0], TOL);

        FheException e = assertThrows(FheException.class, () -> BlindMath.multiply(two, enc(2.0)));
        assertTrue(e.getMessage().contains("two chained multiplications"),
            "the caller must learn it ran out of depth, not that a pointer was NULL: " + e.getMessage());
    }

    @Test
    void afterTwoMultipliesAScalarPast524288WrapsAndNothingCanDetectIt() {
        // A documented limit, pinned so the docs stay honest. After two multiplies a 60-bit modulus
        // carries a 40-bit scale, which leaves 20 bits signed: 2^19. One level up there are 100.
        Ciphertext once = BlindMath.multiply(encScalar(1000.0), encScalar(1000.0));
        assertEquals(1_000_000.0, decScalar(once), 0.1);

        assertEquals(500_000.0, decScalar(BlindMath.multiply(
            BlindMath.multiply(encScalar(1000.0), encScalar(500.0)), encScalar(1.0))), 0.1);
        assertEquals(1_000_000.0 - (1 << 20), decScalar(BlindMath.multiply(once, encScalar(1.0))), 10.0);
    }

    private static Ciphertext encScalar(double value) {
        FheContext ctx = BlindContext.getFheContext();
        try (var ct = new FheCiphertextNative(ctx.encryptDouble(value), ctx)) {
            return ct.toBlindCiphertext();
        }
    }

    private static double decScalar(Ciphertext c) {
        FheContext ctx = BlindContext.getFheContext();
        try (var ct = FheCiphertextNative.fromBlindCiphertext(ctx, c)) {
            return ctx.decryptDouble(ct.handle());
        }
    }

    @Test
    void ckksIsStillTheSchemeOfTheResult() {
        Ciphertext sum = BlindMath.add(BlindMath.multiply(enc(1.0), enc(1.0)), enc(1.0));
        assertEquals(Scheme.CKKS, sum.scheme());
    }
}
