package se.deversity.blindbean.async;

import se.deversity.blindbean.context.BlindContext;
import se.deversity.blindbean.core.Ciphertext;
import se.deversity.blindbean.math.PaillierKeyPair;
import se.deversity.blindbean.math.PaillierMath;
import se.deversity.asynctest.AsyncTest;
import se.deversity.asynctest.BeforeEachInvocation;
import se.deversity.asynctest.DetectorType;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;

import java.math.BigInteger;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Concurrent stress tests for BlindAsync and its dependencies using async-test-lib.
 *
 * Each @AsyncTest launches all threads simultaneously through a CyclicBarrier,
 * forcing real thread collisions that sequential @Test runs miss.
 *
 * Coverage:
 *   1. Executor DCL initialization race
 *   2. Semaphore permit release on exception
 *   3. BlindContext snapshot propagation correctness
 *   4. Virtual-thread carrier pinning
 *   5. Concurrent CompletableFuture fan-out (no leaked futures)
 *   6. PaillierMath thread-safety under high contention
 */
class BlindAsyncConcurrencyTest {

    // Generated once per test-class load; reused by per-thread BlindContext.init(keyPair) calls.
    // Generating a fresh 1024-bit key pair per invocation (2000+ times in tests 3 and 7) is the
    // primary cause of the CI "Install Core Library" timeout on 2-vCPU GitHub Actions runners.
    private static final PaillierKeyPair SHARED_KEY_PAIR = new PaillierKeyPair(1024);  // test-only key size: keygen speed, NOT a production size (see BlindContext.DEFAULT_PAILLIER_BITS)

    private static final PaillierMath SHARED_PAILLIER = new PaillierMath(SHARED_KEY_PAIR);

    @BeforeEach
    void setup() {
        BlindAsync.shutdown(); // each test method starts with a fresh executor
        BlindContext.init();
    }

    @AfterEach
    void teardown() {
        BlindAsync.shutdown();
        BlindContext.clear();
    }

    // ── 1. Executor DCL initialization ────────────────────────────────────

    /**
     * All 50 threads hit executor() simultaneously on invocation 1 (post-shutdown).
     * The volatile + double-checked locking pattern in BlindAsync.executor() must
     * survive without races or stale reads.
     */
    @AsyncTest(
        threads = 50,
        invocations = 20,
        includes = { DetectorType.DOUBLE_CHECKED_LOCKING, DetectorType.RACE_CONDITIONS, DetectorType.VISIBILITY }
    )
    void executorInitializationNeverRaces() {
        BlindAsync.runAsync(() -> {}).join();
    }

    // ── 2. Semaphore permit integrity on exception ─────────────────────────

    /**
     * ~20% of submitted tasks throw a RuntimeException. The finally block inside
     * BlindAsync must always release the semaphore permit regardless. A permit leak
     * would starve subsequent tasks and cause a test timeout.
     */
    @AsyncTest(
        threads = 20,
        invocations = 100,
        timeoutMs = 8000,
        includes = { DetectorType.SEMAPHORE, DetectorType.COMPLETABLE_FUTURE_EXCEPTIONS, DetectorType.INTERRUPT_MISHANDLING }
    )
    void semaphorePermitsAlwaysReleasedOnException() {
        BlindAsync.runAsync(() -> {
            if (ThreadLocalRandom.current().nextInt(5) == 0) {
                throw new IllegalStateException("intentional task failure");
            }
        }).exceptionally(ignored -> null).join();
    }

    // ── 3. BlindContext snapshot propagation correctness ──────────────────

    /**
     * Every concurrent thread initializes its own Paillier context, submits a
     * runAsync task, and asserts the virtual thread received exactly its context —
     * not a stale or different thread's snapshot.
     *
     * Exercises the snapshot-capture-before-dispatch path in BlindAsync.runAsync().
     */
    @AsyncTest(
        threads = 20,
        invocations = 100,
        includes = DetectorType.RACE_CONDITIONS
    )
    void contextSnapshotPropagatedToCorrectVirtualThread() throws Exception {
        BlindContext.init(SHARED_KEY_PAIR); // each thread gets its own ThreadLocal; reuse key pair to avoid per-invocation prime generation
        PaillierMath local = BlindContext.getPaillier();

        AtomicReference<PaillierMath> asyncMath = new AtomicReference<>();
        BlindAsync.runAsync(() -> asyncMath.set(BlindContext.getPaillier())).get();

        assertSame(local, asyncMath.get(),
                "Virtual thread must receive exactly the caller's PaillierMath, not another thread's");
        BlindContext.clear();
    }

    // ── 4. Virtual-thread pinning ─────────────────────────────────────────

    /**
     * Verifies that BlindAsync's runAsync lambda does not pin its virtual thread to
     * the carrier platform thread. Pinning would break scalability and defeat the
     * purpose of virtual threads.
     *
     * Semaphore.acquireUninterruptibly() parks via LockSupport — must not pin.
     * BlindContext.restore() uses ThreadLocal.set() — must not pin.
     *
     * Note: virtualThreadStressMode is intentionally OFF. HIGH/EXTREME modes pin
     * all carrier threads, which causes the semaphore's virtual-thread park to stall
     * (no free carrier to resume on) — that is a stress-mode effect, not a bug in
     * our code. OFF lets the pinning *detector* run cleanly on real work.
     */
    @AsyncTest(
        threads = 20,
        invocations = 50,
        useVirtualThreads = true,
        virtualThreadStressMode = "OFF",
        timeoutMs = 15000,
        includes = DetectorType.VIRTUAL_THREAD_PINNING
    )
    void runAsyncDoesNotPinCarrierThread() {
        BlindAsync.supplyAsync(() -> BigInteger.TWO).join();
    }

    // ── 5. Concurrent fan-out: no leaked or abandoned futures ─────────────

    /**
     * Fans out 3 concurrent runAsync tasks per test-thread, all of which must
     * complete. A future that is submitted but never completed would deadlock
     * or timeout — caught by the completion-leak detector.
     */
    @AsyncTest(
        threads = 10,
        invocations = 50,
        includes = { DetectorType.COMPLETABLE_FUTURE_COMPLETION_LEAKS, DetectorType.COMPLETABLE_FUTURE_EXCEPTIONS, DetectorType.RESOURCE_LEAKS }
    )
    void fanOutFuturesAlwaysComplete() {
        CompletableFuture.allOf(
            BlindAsync.runAsync(() -> {}),
            BlindAsync.runAsync(() -> {}),
            BlindAsync.runAsync(() -> {})
        ).join();
    }

    // ── 6. PaillierMath concurrent encrypt / decrypt ───────────────────────

    /**
     * Hammers PaillierMath.encrypt() and decrypt() from 20 concurrent threads.
     * PaillierMath is designed thread-safe: the key pair is immutable and its SecureRandom is
     * itself thread-safe. The crypto detectors added in async-test-lib 1.7.0 police exactly that
     * claim — a shared SecureRandom used unsafely, or stateful crypto (Cipher/Mac/Signature)
     * shared across threads, would silently weaken or corrupt every ciphertext this library
     * produces, so they are asserted here rather than assumed.
     */
    @AsyncTest(
        threads = 20,
        invocations = 20,
        timeoutMs = 30000,
        includes = { DetectorType.RACE_CONDITIONS, DetectorType.ATOMICITY_VIOLATIONS, DetectorType.SHARED_SECURE_RANDOM, DetectorType.SHARED_STATEFUL_CRYPTO }
    )
    void paillierEncryptDecryptIsThreadSafe() {
        long raw = ThreadLocalRandom.current().nextLong(1_000_000L);
        BigInteger original = BigInteger.valueOf(raw);
        // One instance for all 20 threads. This used to call BlindContext.getPaillier(), and the
        // worker threads have no context, so each generated its own key pair and nothing was shared.
        Ciphertext ct = SHARED_PAILLIER.encrypt(original);
        assertEquals(original, SHARED_PAILLIER.decrypt(ct));
    }

    // ── 7. Snapshot / restore round-trip under concurrent BlindContext.init ─

    /**
     * Concurrent threads each initialize their own context, capture a snapshot,
     * immediately restore it onto the same thread, and re-read the context.
     * Verifies restore() never clobbers another thread's state via the ThreadLocal.
     */
    @AsyncTest(
        threads = 30,
        invocations = 20,
        timeoutMs = 30000,
        includes = DetectorType.RACE_CONDITIONS
    )
    void snapshotRestoreRoundTripIsIsolated() {
        BlindContext.init(SHARED_KEY_PAIR); // reuse key pair — avoids per-invocation prime generation on CI
        PaillierMath before = BlindContext.getPaillier();

        BlindContext.Snapshot snap = BlindContext.snapshot();
        BlindContext.clear();
        BlindContext.restore(snap);

        assertSame(before, BlindContext.getPaillier(),
                "restore() must put back exactly the snapshotted PaillierMath");
        BlindContext.clear();
    }

    // ── 8. Executor churn: simultaneous shutdown and re-init ──────────────

    /**
     * Stresses the atomic re-initialization of the virtual executor and its 
     * companion semaphore. Multiple threads racing to shutdown() while others 
     * call runAsync() must not result in NullPointerException or double-initialized 
     * semaphores (leaking permits).
     */
    @AsyncTest(
        threads = 50,
        invocations = 50,
        timeoutMs = 30000,
        includes = { DetectorType.RACE_CONDITIONS, DetectorType.VISIBILITY }
    )
    void churnExecutorShutdownAndInit() {
        if (ThreadLocalRandom.current().nextBoolean()) {
            BlindAsync.shutdown();
        } else {
            BlindAsync.runAsync(() -> {}).join();
        }
    }

    // ── 9. Permit integrity under high contention ─────────────────────────

    /**
     * Submits 100 concurrent tasks when only few permits (CPU cores) are available.
     * All tasks must eventually complete. If a permit is hung or leaked, the 
     * CompletableFuture completion leak detector will fire.
     */
    @AsyncTest(
        threads = 100,
        invocations = 10,
        timeoutMs = 15000,
        includes = DetectorType.COMPLETABLE_FUTURE_COMPLETION_LEAKS
    )
    void permitHoggingDoesNotPreventFutureCompletion() {
        BlindAsync.runAsync(() -> {
            // simulate brief CPU work
            BigInteger.valueOf(123456789L).pow(100);
        }).join();
    }
}
