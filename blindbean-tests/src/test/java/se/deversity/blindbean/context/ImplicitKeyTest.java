package se.deversity.blindbean.context;

import se.deversity.blindbean.async.BlindAsync;
import se.deversity.blindbean.core.Ciphertext;
import se.deversity.blindbean.math.PaillierKeyPair;
import se.deversity.blindbean.math.PaillierMath;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code getPaillier()} generates a key pair when the thread has none. On a virtual thread that key
 * is lost with the thread, so whatever it encrypted can never be read again.
 *
 * <p>The way in was forgetting {@code BlindContext.init()} (or calling it on another thread) before
 * an async wrapper call: the future completed normally, the entity held a well-formed ciphertext,
 * and the only key for it had already been garbage-collected.
 */
class ImplicitKeyTest {

    @BeforeEach
    void noContext() {
        BlindContext.clear();
        BlindAsync.shutdown();
    }

    @AfterEach
    void teardown() {
        BlindAsync.shutdown();
        BlindContext.clear();
    }

    @Test
    void anAsyncEncryptWithoutAContextFailsInsteadOfUsingAKeyNobodyKeeps() {
        AtomicReference<Ciphertext> stored = new AtomicReference<>();

        ExecutionException e = assertThrows(ExecutionException.class, () ->
            BlindAsync.runAsync(() -> stored.set(BlindContext.getPaillier().encrypt(BigInteger.TEN))).get());

        IllegalStateException cause = assertInstanceOf(IllegalStateException.class, e.getCause());
        assertTrue(cause.getMessage().contains("BlindContext.init"), cause.getMessage());
        assertTrue(cause.getMessage().contains("snapshot"), cause.getMessage());
        assertNull(stored.get(), "nothing may be encrypted under a key that dies with the thread");
    }

    @Test
    void anyVirtualThreadIsRefusedNotOnlyBlindAsyncs() throws Exception {
        AtomicReference<Throwable> seen = new AtomicReference<>();
        Thread.ofVirtual().start(() -> {
            try {
                BlindContext.getPaillier();
            } catch (IllegalStateException e) {
                seen.set(e);
            }
        }).join();
        assertNotNull(seen.get(), "a virtual thread must not get an implicit key");
    }

    @Test
    void aVirtualThreadThatInitialisesItsOwnContextWorks() throws Exception {
        PaillierKeyPair keys = new PaillierKeyPair(512);
        BigInteger result = BlindAsync.supplyAsync(() -> {
            BlindContext.init(keys);
            PaillierMath math = BlindContext.getPaillier();
            return math.decryptSigned(math.encrypt(BigInteger.TEN));
        }).get();
        assertEquals(BigInteger.TEN, result);
    }

    @Test
    void anAsyncTaskThatNeverTouchesPaillierNeedsNoContext() throws Exception {
        assertEquals("ok", BlindAsync.supplyAsync(() -> "ok").get());
    }

    @Test
    void aPlatformThreadStillGetsTheImplicitKeyAndKeepsIt() {
        // Documented behaviour, unchanged: the key stays on the thread and can be exported from it.
        PaillierMath first = BlindContext.getPaillier();
        assertSame(first, BlindContext.getPaillier());
    }

    @Test
    void aRotationWithoutASourceContextIsRefused() {
        // fromCurrent() went through getPaillier(), so it invented a source key. Stamped rows were
        // refused by it, but legacy rows carry no stamp: each one decrypted to garbage under the
        // invented key and was written back, validly encrypted, under the new one.
        PaillierKeyPair target = new PaillierKeyPair(512);
        IllegalStateException e = assertThrows(IllegalStateException.class,
            () -> BlindRotation.fromCurrent(target));
        assertTrue(e.getMessage().contains("loadKeys"), e.getMessage());
        assertNull(BlindContext.snapshot().paillier(), "the refusal must not install a key either");
    }
}
