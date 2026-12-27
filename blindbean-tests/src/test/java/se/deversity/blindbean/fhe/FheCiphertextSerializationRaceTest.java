package se.deversity.blindbean.fhe;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.LockSupport;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The {@link FheContextCloseRaceTest} contract, for reading a ciphertext back from bytes.
 *
 * <p>{@code FheCiphertextNative.deserialize} checked that the context was open and then called into
 * SEAL without {@code FheContext.nativeLock}, so a {@code close()} on another thread could free the
 * native context while SEAL was validating against it. Every generated operation starts by
 * deserializing its operands, so this is the first thing an async task does when its caller has
 * already called {@code BlindContext.clear()}.
 */
@Tag("native")
class FheCiphertextSerializationRaceTest {

    private static final int ROUNDS = 40;
    private static final int WORKERS = 8;

    @Test
    void deserializingWhileTheContextClosesEitherSucceedsOrReportsItClosed() throws Exception {
        ConcurrentLinkedQueue<Throwable> unexpected = new ConcurrentLinkedQueue<>();
        AtomicInteger completed = new AtomicInteger();
        AtomicInteger refused = new AtomicInteger();

        for (int round = 0; round < ROUNDS; round++) {
            FheContext ctx = FheContext.bfv(4096);   // 4096 for speed: lifecycle, not parameters
            byte[] bytes;
            try (var ct = new FheCiphertextNative(ctx.encryptLong(7), ctx)) {
                bytes = ct.serialize();
            }
            CountDownLatch start = new CountDownLatch(1);
            List<Thread> workers = new ArrayList<>();
            for (int w = 0; w < WORKERS; w++) {
                workers.add(Thread.ofPlatform().start(() -> {
                    try {
                        start.await();
                        while (true) {
                            try (var ct = FheCiphertextNative.deserialize(ctx, bytes)) {
                                assertEquals(bytes.length, ct.serialize().length);
                            }
                            completed.incrementAndGet();
                        }
                    } catch (FheException e) {
                        if (e.getMessage() != null && e.getMessage().contains("has been closed")) {
                            refused.incrementAndGet();
                        } else {
                            unexpected.add(e);
                        }
                    } catch (Throwable t) {
                        unexpected.add(t);
                    }
                }));
            }
            start.countDown();
            LockSupport.parkNanos(TimeUnit.MICROSECONDS.toNanos(ThreadLocalRandom.current().nextInt(200, 3000)));
            ctx.close();
            for (Thread t : workers) {
                t.join(TimeUnit.SECONDS.toMillis(30));
                assertFalse(t.isAlive(), "a worker never noticed the context closing");
            }
        }

        assertTrue(unexpected.isEmpty(),
            "deserialize racing close() must succeed or throw FheException(closed); got "
            + unexpected.size() + ", first: " + unexpected.peek());
        assertTrue(completed.get() > 0, "nothing completed, so nothing raced close()");
        assertEquals(ROUNDS * WORKERS, refused.get(), "every worker must stop on the closed context");
    }
}
