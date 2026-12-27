package se.deversity.blindbean.context;

import se.deversity.blindbean.annotations.Scheme;
import se.deversity.blindbean.core.Ciphertext;
import se.deversity.blindbean.fhe.FheCiphertextNative;
import se.deversity.blindbean.fhe.FheContext;
import se.deversity.blindbean.fhe.FheException;
import se.deversity.blindbean.math.PaillierKeyPair;
import se.deversity.blindbean.math.PaillierMath;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.InvalidClassException;
import java.io.ObjectOutputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Lifecycle, snapshot/restore, and key import/export tests for {@link BlindContext}.
 * All tests exercise the Paillier paths only, so they run without the native FHE library, except
 * the {@code @Tag("native")} nested class, which needs a real BFV context to fail an import against.
 */
public class BlindContextTest {

    @TempDir
    Path tempDir;

    @AfterEach
    public void teardown() {
        BlindContext.clear();
    }

    // ── Lifecycle ─────────────────────────────────────────────────────────

    @Test
    public void getPaillierWithoutInitThrowsAndWithItReturnsOneInstance() {
        BlindContext.clear();
        assertThrows(IllegalStateException.class, BlindContext::getPaillier);

        BlindContext.init();
        PaillierMath paillier = BlindContext.getPaillier();
        assertNotNull(paillier);
        assertSame(paillier, BlindContext.getPaillier(), "subsequent calls must return the same instance");
    }

    @Test
    public void initWithCustomKeyPairIsUsedByGetPaillier() {
        PaillierKeyPair kp = new PaillierKeyPair(512);
        BlindContext.init(kp);
        assertSame(kp, BlindContext.getPaillier().getKeyPair());
    }

    @Test
    public void clearIsIdempotent() {
        BlindContext.init();
        BlindContext.clear();
        BlindContext.clear(); // second call must be a no-op, not an error
        BlindContext.init();
        assertNotNull(BlindContext.getPaillier(), "a cleared thread can be initialised again");
    }

    @Test
    public void clearDropsThePaillierInstance() {
        BlindContext.init();
        PaillierMath before = BlindContext.getPaillier();
        BlindContext.clear();
        assertThrows(IllegalStateException.class, BlindContext::getPaillier, "clear() must drop the instance");
        BlindContext.init();
        assertNotSame(before, BlindContext.getPaillier());
    }

    @Test
    public void getFheContextWithoutInitThrowsHelpfulException() {
        BlindContext.clear();
        FheException e = assertThrows(FheException.class, BlindContext::getFheContext);
        assertTrue(e.getMessage().contains("initBfv"),
            "error message should point the caller at the init methods");
    }

    // ── Snapshot / restore across threads ─────────────────────────────────

    @Test
    public void snapshotRestorePropagatesPaillierAcrossThreads() throws InterruptedException {
        BlindContext.init();
        PaillierMath original = BlindContext.getPaillier();
        BlindContext.Snapshot snapshot = BlindContext.snapshot();

        AtomicReference<PaillierMath> seenOnOtherThread = new AtomicReference<>();
        Thread worker = new Thread(() -> {
            BlindContext.restore(snapshot);
            seenOnOtherThread.set(BlindContext.getPaillier());
            BlindContext.clear();
        });
        worker.start();
        worker.join();

        assertSame(original, seenOnOtherThread.get(),
            "restore() must install the snapshotted Paillier instance on the new thread");
    }

    @Test
    public void emptySnapshotHasNullFields() {
        BlindContext.clear();
        BlindContext.Snapshot snapshot = BlindContext.snapshot();
        assertNull(snapshot.paillier());
        assertNull(snapshot.fhe());
    }

    // ── Key export / import ───────────────────────────────────────────────

    @Test
    public void paillierKeysSurviveExportAndLoad() throws Exception {
        Path bundleFile = tempDir.resolve("keys.bin");
        BigInteger message = BigInteger.valueOf(123456789L);

        BlindContext.init();
        Ciphertext encrypted = BlindContext.getPaillier().encrypt(message);
        BlindContext.exportKeys(bundleFile.toString());

        BlindContext.clear();
        BlindContext.loadKeys(bundleFile.toString());

        assertEquals(message, BlindContext.getPaillier().decrypt(encrypted),
            "a ciphertext from before export must decrypt after loadKeys");
    }

    @Test
    public void exportKeysWithNoStateThrows() {
        BlindContext.clear();
        Path bundleFile = tempDir.resolve("empty.bin");
        FheException e = assertThrows(FheException.class,
            () -> BlindContext.exportKeys(bundleFile.toString()));
        assertTrue(e.getMessage().contains("No open BlindContext"),
            "the original failure must not be wrapped in a generic export error, got: " + e.getMessage());
    }

    /**
     * A failed export must not destroy the destination. FileOutputStream truncates on open, so
     * validating after opening it would wipe a previously exported bundle — irrecoverable key
     * loss — on the way to throwing.
     */
    @Test
    public void failedExportLeavesAnExistingBundleIntact() throws Exception {
        Path bundleFile = tempDir.resolve("keys.bin");
        BigInteger message = BigInteger.valueOf(987654321L);

        BlindContext.init();
        Ciphertext encrypted = BlindContext.getPaillier().encrypt(message);
        BlindContext.exportKeys(bundleFile.toString());
        byte[] goodBundle = Files.readAllBytes(bundleFile);

        // Same path, but nothing initialized on this thread — the export must refuse.
        BlindContext.clear();
        assertThrows(FheException.class, () -> BlindContext.exportKeys(bundleFile.toString()));

        assertArrayEquals(goodBundle, Files.readAllBytes(bundleFile),
            "a rejected export must leave the previously exported bundle byte-for-byte intact");

        // And the surviving bundle must still be usable.
        BlindContext.loadKeys(bundleFile.toString());
        assertEquals(message, BlindContext.getPaillier().decrypt(encrypted),
            "the preserved bundle must still decrypt ciphertexts from before the failed export");
    }

    /**
     * A key pair that serializes partway and then fails: the bundle header and class descriptors
     * reach the stream before ObjectOutputStream finds the unserializable field. This is the
     * shape of a disk-full or I/O error during the write itself (#224), reachable through the
     * public API without a filesystem fault injector.
     */
    private static final class UnserializableKeyPair extends PaillierKeyPair {
        private static final long serialVersionUID = 1L;
        @SuppressWarnings({"unused", "serial"})
        private final Object notSerializable = new Object();

        UnserializableKeyPair() {
            super(512);
        }
    }

    /**
     * Opening the destination with a truncating FileOutputStream and then failing during the
     * write left a partial file where the previous good bundle was (#224). The export must
     * write elsewhere and only replace the destination once the new bundle is complete.
     */
    @Test
    public void exportFailingMidWriteLeavesAnExistingBundleIntact() throws Exception {
        Path bundleFile = tempDir.resolve("keys.bin");
        BigInteger message = BigInteger.valueOf(55555L);

        BlindContext.init();
        Ciphertext encrypted = BlindContext.getPaillier().encrypt(message);
        BlindContext.exportKeys(bundleFile.toString());
        byte[] goodBundle = Files.readAllBytes(bundleFile);

        BlindContext.init(new UnserializableKeyPair());
        FheException e = assertThrows(FheException.class,
            () -> BlindContext.exportKeys(bundleFile.toString()));
        assertTrue(e.getMessage().contains("Key export failed"),
            "a write failure must be reported as an export failure, got: " + e.getMessage());

        assertArrayEquals(goodBundle, Files.readAllBytes(bundleFile),
            "an export that fails mid-write must leave the previous bundle byte-for-byte intact");
        try (var entries = Files.list(tempDir)) {
            assertEquals(java.util.List.of(bundleFile), entries.toList(),
                "a failed export must not leave a temporary file behind");
        }

        BlindContext.clear();
        BlindContext.loadKeys(bundleFile.toString());
        assertEquals(message, BlindContext.getPaillier().decrypt(encrypted),
            "the preserved bundle must still decrypt ciphertexts from before the failed export");
    }

    @Test
    public void successfulExportLeavesOnlyTheBundleInTheDirectory() throws Exception {
        Path bundleFile = tempDir.resolve("keys.bin");
        BlindContext.init();
        BlindContext.exportKeys(bundleFile.toString());
        // Export twice: the second one replaces an existing file, the path #224 changes.
        BlindContext.exportKeys(bundleFile.toString());

        try (var entries = Files.list(tempDir)) {
            assertEquals(java.util.List.of(bundleFile), entries.toList(),
                "export must not leave a temporary file next to the bundle");
        }
    }

    @Test
    public void exportToAnUnwritableDestinationThrowsFheException() {
        BlindContext.init();
        // A directory can never be opened as a file — the write failure must surface as an
        // FheException rather than a raw FileNotFoundException.
        FheException e = assertThrows(FheException.class,
            () -> BlindContext.exportKeys(tempDir.toString()));
        assertTrue(e.getMessage().contains("Key export failed"),
            "a write failure must be reported as an export failure, got: " + e.getMessage());
    }

    @Test
    public void loadKeysFromMissingFileThrowsFheException() {
        assertThrows(FheException.class,
            () -> BlindContext.loadKeys(tempDir.resolve("does-not-exist.bin").toString()));
    }

    /**
     * A bundle that fails to load must leave the thread exactly as it was. loadKeys used to install
     * the bundle's Paillier keys first, then close the thread's FHE context to build the new one,
     * and only then discover that the native keys would not import. The caller was left on the
     * bundle's Paillier keys with no FHE context at all, so the failed load had destroyed a working
     * key set rather than leaving it alone.
     */
    @Nested
    @Tag("native")
    class FailedLoad {

        @Test
        public void aBundleWhoseNativeKeysDoNotImportLeavesTheThreadsKeysUntouched() throws Exception {
            PaillierKeyPair installed = new PaillierKeyPair(512);
            BlindContext.init(installed);
            BlindContext.initBfv(8192);
            FheContext fheBefore = BlindContext.getFheContext();

            Path corrupt = tempDir.resolve("corrupt.bin");
            try (ObjectOutputStream oos = new ObjectOutputStream(Files.newOutputStream(corrupt))) {
                oos.writeObject(new KeyBundle(new PaillierKeyPair(512), Scheme.BFV, 8192, 0.0,
                                              new byte[] {1, 2, 3}));
            }

            assertThrows(FheException.class, () -> BlindContext.loadKeys(corrupt.toString()));

            assertSame(installed, BlindContext.getPaillier().getKeyPair(),
                "a failed load must not have swapped in the bundle's Paillier keys");
            assertSame(fheBefore, BlindContext.getFheContext(),
                "a failed load must not have closed or replaced the thread's FHE context");
            try (FheCiphertextNative ct = new FheCiphertextNative(fheBefore.encryptLong(7L), fheBefore)) {
                assertEquals(7L, fheBefore.decryptLong(ct.handle()),
                    "the surviving FHE context must still be open and working");
            }
        }
    }

    @Test
    public void loadKeysRejectsForeignSerializedClasses() throws Exception {
        Path malicious = tempDir.resolve("gadget.bin");
        try (ObjectOutputStream oos = new ObjectOutputStream(Files.newOutputStream(malicious))) {
            HashMap<String, String> notAKeyBundle = new HashMap<>();
            notAKeyBundle.put("payload", "gadget");
            oos.writeObject(notAKeyBundle);
        }

        FheException e = assertThrows(FheException.class,
            () -> BlindContext.loadKeys(malicious.toString()));
        assertInstanceOf(InvalidClassException.class, e.getCause(),
            "the deserialization filter must reject classes outside the KeyBundle allowlist");
    }
}
