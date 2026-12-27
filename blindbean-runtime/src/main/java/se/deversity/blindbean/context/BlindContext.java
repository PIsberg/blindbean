package se.deversity.blindbean.context;

import se.deversity.blindbean.fhe.FheContext;
import se.deversity.blindbean.fhe.FheException;
import se.deversity.blindbean.math.PaillierKeyPair;
import se.deversity.blindbean.math.PaillierMath;

import org.jspecify.annotations.Nullable;

import static java.lang.System.Logger.Level.DEBUG;
import static java.lang.System.Logger.Level.INFO;
import static java.lang.System.Logger.Level.WARNING;

import se.deversity.vibetags.annotations.AIAudit;
import se.deversity.vibetags.annotations.AICore;
import se.deversity.vibetags.annotations.AIIdempotent;
import se.deversity.vibetags.annotations.AIInputSanitized;
import se.deversity.vibetags.annotations.AIPublicAPI;
import se.deversity.vibetags.annotations.AISecure;
import se.deversity.vibetags.annotations.AITestDriven;
import se.deversity.vibetags.annotations.AIThreadSafe;

/**
 * Thread-local context holder for all BlindBean cryptographic backends.
 * <p>
 * Manages separate contexts for Paillier (PHE) and SEAL-backed FHE schemes.
 * Must be initialized before any cryptographic operation. Supports both
 * manual lifecycle management and try-with-resources via {@link #clear()}.
 */
@AICore
@AIPublicAPI
@AIAudit(checkFor = {"Resource Leaks", "Thread Safety", "Context Closure failures"})
@AIThreadSafe(strategy = AIThreadSafe.Strategy.THREAD_LOCAL,
              note = "Paillier and FHE state isolated in ThreadLocal fields; snapshot()/restore() required to propagate across virtual-thread boundaries")
@AISecure(aspect = "key-management")
@AITestDriven(coverageGoal = 90, testLocation = "src/test/java/se.deversity.blindbean/context")
public class BlindContext {

    /**
     * Platform logging, so a consumer binds whatever backend it already uses and BlindBean adds no
     * logging dependency to anyone's compile path.
     *
     * <p>Nothing here logs key material, plaintext or ciphertext bytes at any level. That is not a
     * style preference: {@code KeyBundle.paillierKeyPair} and {@code KeyBundle.nativeFhePayload}
     * carry an {@code @AISecureLogging} OMIT policy, and {@code BlindRotation} and {@code KeyBundle}
     * are {@code @AIPrivacy}-guarded. What is logged is shape and lifecycle: scheme, modulus size,
     * counts, byte lengths, and the key tag, which is a public generation identifier derived from
     * the public modulus and truncated here to 4 bytes.
     */
    private static final System.Logger LOG = System.getLogger(BlindContext.class.getName());

    private static final ThreadLocal<PaillierMath> paillierInstance = new ThreadLocal<>();
    private static final ThreadLocal<FheContext>    fheInstance      = new ThreadLocal<>();

    // ── Paillier (unchanged from original API) ────────────────

    /**
     * Default Paillier modulus size, in bits.
     *
     * <p>Paillier's hardness is factoring {@code n = p*q}, so the modulus is sized like an RSA
     * one. The previous default of 1024 was a 1024-bit modulus — roughly 80-bit security, which
     * NIST disallowed after 2013 — and it was the value every example told users to adopt,
     * including when generating the <em>new</em> key during a rotation, which is very often done
     * precisely because the old one is no longer trusted. 2048 is the minimum that still
     * qualifies; raise it to 3072 if you want to claim the 128-bit equivalence the BFV/CKKS
     * parameters carry.
     *
     * <p>{@code PaillierKeyPair} splits this across the two primes, so this is the size of
     * {@code n}, not of {@code p}.
     */
    public static final int DEFAULT_PAILLIER_BITS = 2048;

    public static void init() {
        long startNanos = System.nanoTime();
        LOG.log(DEBUG, "No key pair supplied; generating a {0}-bit Paillier modulus", DEFAULT_PAILLIER_BITS);

        PaillierMath math = new PaillierMath(new PaillierKeyPair(DEFAULT_PAILLIER_BITS));
        paillierInstance.set(math);

        LOG.log(INFO, "Paillier context ready: {0}-bit modulus, keyTag={1}, keygen took {2} ms",
            DEFAULT_PAILLIER_BITS, tagOf(math), millisSince(startNanos));
    }

    public static void init(PaillierKeyPair keyPair) {
        PaillierMath math = new PaillierMath(keyPair);
        paillierInstance.set(math);

        LOG.log(INFO, "Paillier context ready: caller-supplied key pair, keyTag={0}", tagOf(math));
    }

    /**
     * The calling thread's Paillier backend.
     *
     * <p>A platform thread that has none gets a freshly generated key pair, with a WARNING: that key
     * exists on this thread only, and unless this thread calls {@link #exportKeys(String)} everything
     * encrypted under it is unreadable once the thread ends. Call {@link #init()} or
     * {@link #loadKeys(String)} first rather than relying on it.
     *
     * <p>A virtual thread is refused instead. It is never reused, so the key would be discarded with
     * the task that generated it, and the ciphertexts it wrote could not be read by anyone.
     *
     * @throws IllegalStateException on a virtual thread with no Paillier context
     */
    public static PaillierMath getPaillier() {
        PaillierMath instance = paillierInstance.get();
        if (instance == null) {
            Thread thread = Thread.currentThread();
            if (thread.isVirtual()) {
                throw new IllegalStateException(
                    "No Paillier context on this virtual thread, and generating one here would encrypt "
                    + "under a key that is discarded when the thread ends. Call BlindContext.init(...) or "
                    + "loadKeys(...) on the calling thread before starting async work (BlindAsync carries "
                    + "it over), or carry it yourself with BlindContext.snapshot() and restore().");
            }
            LOG.log(WARNING, "No Paillier context on thread {0}; generating a key pair that only this thread "
                + "holds. Unless it is exported from here, everything it encrypts is unreadable once the "
                + "thread ends. Call BlindContext.init() or loadKeys() first.", thread.getName());
            init();
            return paillierInstance.get();
        }
        return instance;
    }

    /** The calling thread's Paillier backend if it has one. Never generates a key. */
    static @Nullable PaillierMath currentPaillier() {
        return paillierInstance.get();
    }

    // ── FHE (BFV / CKKS via Microsoft SEAL) ───────────────────

    /**
     * Initializes a BFV FHE context for the calling thread.
     * @param polyModulusDegree polynomial modulus degree (e.g., 4096, 8192, 16384)
     */
    public static void initBfv(int polyModulusDegree) {
        closeExistingFhe();
        long startNanos = System.nanoTime();
        LOG.log(DEBUG, "Creating a BFV context, polyModulusDegree={0}", polyModulusDegree);

        fheInstance.set(FheContext.bfv(polyModulusDegree));

        LOG.log(INFO, "BFV context ready: polyModulusDegree={0}, setup took {1} ms",
            polyModulusDegree, millisSince(startNanos));
    }

    /**
     * Initializes a CKKS FHE context for the calling thread.
     * @param polyModulusDegree polynomial modulus degree
     * @param scale CKKS scale parameter, 2^30 to 2^60 (e.g., 2^40). With the degree it decides how many
     *              multiplies can be chained; see {@link FheContext#ckks}
     */
    public static void initCkks(int polyModulusDegree, double scale) {
        closeExistingFhe();
        long startNanos = System.nanoTime();
        LOG.log(DEBUG, "Creating a CKKS context, polyModulusDegree={0}, scale={1}", polyModulusDegree, scale);

        fheInstance.set(FheContext.ckks(polyModulusDegree, scale));

        LOG.log(INFO, "CKKS context ready: polyModulusDegree={0}, scale={1}, setup took {2} ms",
            polyModulusDegree, scale, millisSince(startNanos));
    }

    /**
     * Returns the FHE context for the calling thread.
     * @throws FheException if no FHE context has been initialized
     */
    public static FheContext getFheContext() {
        FheContext instance = fheInstance.get();
        if (instance == null) {
            throw new FheException("No FHE context initialized. Call BlindContext.initBfv() or initCkks() first.");
        }
        return instance;
    }

    // ── Serialization & Key Management ────────────────────────
    
    /**
     * Exports the current combined Paillier and Microsoft SEAL encryption states to a file.
     * This secures the keys allowing the application to persist data over restarts.
     * <p>
     * An existing file at {@code filePath} is rewritten in place, through any symbolic link, so it
     * keeps its owner, group, mode, ACL and hard links, and a symlinked key path stays a link. While
     * it is rewritten, its previous bytes are kept in a backup beside it ({@code .<name>.bak}, with
     * the same access), and an I/O error during the write puts them back. A failed export therefore
     * never loses the previous bundle. If the process is killed mid-write, that backup is left
     * behind, and later exports refuse to run until it is restored or removed.
     * @param filePath the destination binary path to stream the bundle to.
     * @throws FheException if there is nothing to export, {@code filePath} is a directory, or the
     *         bundle cannot be written
     */
    @AISecure(aspect = "key-serialization")
    public static void exportKeys(
            @AIInputSanitized({AIInputSanitized.SanitizerType.PATH_TRAVERSAL}) String filePath) {
        // Assemble the bundle *before* touching the filesystem, so a validation failure or a
        // failing native exportState never creates a backup or touches the destination.
        PaillierKeyPair kp = paillierInstance.get() != null ? paillierInstance.get().getKeyPair() : null;
        FheContext ctx = fheInstance.get();

        if (ctx == null && kp == null) {
            throw new FheException("No open BlindContext elements available to export");
        }

        // A failure here (e.g. the native exportState) propagates as-is and leaves the
        // destination untouched, which is the whole point of building the bundle first.
        KeyBundle bundle = new KeyBundle(
                kp,
                ctx != null ? ctx.scheme() : null,
                ctx != null ? ctx.polyModulusDegree() : 0,
                ctx != null ? ctx.scale() : 0.0,
                ctx != null ? ctx.exportState() : null
        );

        // Serialize in memory first, so a bundle that cannot be serialized never touches the
        // destination. KeyFileWriter then rewrites the existing file in place with a backup (#224):
        // the old bundle survives a failed write, and the file keeps its identity and attributes,
        // which the temp-file rename this replaced did not.
        byte[] serialized = null;
        try {
            java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
            try (java.io.ObjectOutputStream oos = new java.io.ObjectOutputStream(buffer)) {
                oos.writeObject(bundle);
            }
            serialized = buffer.toByteArray();
            KeyFileWriter.write(java.nio.file.Path.of(filePath), serialized);

            // Sizes and scheme only. The payload and the key pair are OMIT-masked. The payload is
            // read into a local first: calling the nullable getter twice inside a ternary is the
            // shape SpotBugs flags as NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE, and it is right to.
            byte[] exportedState = bundle.getNativeFhePayload();
            LOG.log(INFO, "Key bundle exported to {0}: paillier={1}, fheScheme={2}, nativeState={3} bytes",
                filePath,
                kp != null ? "yes" : "no",
                ctx != null ? ctx.scheme() : "none",
                exportedState != null ? exportedState.length : 0);
        } catch (java.io.IOException | RuntimeException e) {
            // The cause's message carries paths and class names, never key material.
            throw new FheException("Key export failed: " + e.getMessage(), e);
        } finally {
            if (serialized != null) {
                java.util.Arrays.fill(serialized, (byte) 0);
            }
        }
    }

    /**
     * The classes a legitimate {@link KeyBundle} graph can contain, by serialized name. The one
     * array it carries ({@code byte[]}: BigInteger magnitudes and the native payload) is listed
     * separately in {@link KeyBundleInputStream}, because the filter syntax matches array
     * element types, not array names.
     */
    private static final java.util.Set<String> KEY_BUNDLE_CLASSES = java.util.Set.of(
            "se.deversity.blindbean.context.KeyBundle",
            "se.deversity.blindbean.math.PaillierKeyPair",
            "se.deversity.blindbean.annotations.Scheme",
            "java.lang.Enum",
            "java.lang.Number",
            "java.math.BigInteger");

    /**
     * Deserialization allowlist for {@link #loadKeys(String)}: only {@link #KEY_BUNDLE_CLASSES}.
     * Everything else is rejected before instantiation, blocking deserialization-gadget attacks
     * via tampered key files. {@code loadKeys} merges a per-file array-length bound into it.
     */
    private static final java.io.ObjectInputFilter KEY_BUNDLE_FILTER =
            java.io.ObjectInputFilter.Config.createFilter(
                String.join(";", KEY_BUNDLE_CLASSES) + ";maxdepth=10;!*");

    /**
     * Checks the allowlist <em>before</em> a class is loaded. The JDK resolves a stream's class
     * name before it consults the filter, so a tampered name was loaded first: with the case of
     * one letter flipped ({@code se.deVersity...KeyBundle}) a case-insensitive filesystem (Windows,
     * default macOS) finds the real class file under the wrong name and the JVM throws
     * {@link NoClassDefFoundError}, an {@code Error} that escaped {@code loadKeys}' contract.
     * Rejecting the name here also means no attacker-chosen class is ever loaded at all.
     * Found by {@code KeyBundleLoadFuzzTest}.
     */
    private static final class KeyBundleInputStream extends java.io.ObjectInputStream {
        KeyBundleInputStream(java.io.InputStream in) throws java.io.IOException {
            super(in);
        }

        @Override
        protected Class<?> resolveClass(java.io.ObjectStreamClass desc)
                throws java.io.IOException, ClassNotFoundException {
            String name = desc.getName();
            if (!KEY_BUNDLE_CLASSES.contains(name) && !"[B".equals(name)) {
                throw new java.io.InvalidClassException(name, "not part of a key bundle");
            }
            return super.resolveClass(desc);
        }
    }

    /**
     * Restores encryption context from a previously exported state file.
     * @param filePath the binary bundle path.
     */
    @AISecure(aspect = "key-deserialization")
    public static void loadKeys(
            @AIInputSanitized({AIInputSanitized.SanitizerType.PATH_TRAVERSAL}) String filePath) {
        // Two resources, not one nested constructor: ObjectInputStream's constructor reads the
        // stream header, so an empty, truncated or non-serialized file throws there, before the
        // try owned anything, and leaked the open file handle (on Windows the file then could not
        // be deleted). Found by KeyBundleLoadFuzzTest.
        try (java.io.FileInputStream in = new java.io.FileInputStream(filePath);
             java.io.ObjectInputStream ois = new KeyBundleInputStream(in)) {
            // No array in a real bundle can be longer than the file holding it. Without this
            // bound a 1 KB file claiming a 2 GB byte[] made ObjectInputStream allocate the 2 GB up
            // front: OutOfMemoryError on a small heap, escaping as an Error rather than an
            // FheException. Measured on the open channel, so the file cannot change in between.
            long fileSize = in.getChannel().size();
            ois.setObjectInputFilter(java.io.ObjectInputFilter.merge(KEY_BUNDLE_FILTER,
                info -> info.arrayLength() > fileSize
                    ? java.io.ObjectInputFilter.Status.REJECTED
                    : java.io.ObjectInputFilter.Status.UNDECIDED));
            KeyBundle bundle = (KeyBundle) ois.readObject();
            LOG.log(DEBUG, "Key bundle read from {0}; deserialization filter accepted the graph", filePath);

            PaillierKeyPair paillierKeyPair = bundle.getPaillierKeyPair();
            byte[] restoredState = bundle.getNativeFhePayload();
            se.deversity.blindbean.annotations.Scheme fheScheme = bundle.getFheScheme();

            // Build everything before installing anything. This used to install the Paillier keys
            // and close the thread's FHE context first, then find out the native keys would not
            // import: the caller was left on the bundle's Paillier keys with no FHE context, so a
            // failed load destroyed a working key set instead of leaving it alone.
            FheContext restored = null;
            if (fheScheme != null && restoredState != null) {
                restored = switch (fheScheme) {
                    case BFV  -> FheContext.bfv(bundle.getPolyModulusDegree());
                    case CKKS -> FheContext.ckks(bundle.getPolyModulusDegree(), bundle.getScale());
                    case PAILLIER -> null;
                };
                if (restored != null) {
                    // Mount native pointers strictly; on failure close the context built here,
                    // which was never installed, so the thread's own context is untouched.
                    try {
                        restored.importState(restoredState);
                        LOG.log(DEBUG, "Native {0} state imported: {1} bytes", fheScheme, restoredState.length);
                    } catch (RuntimeException e) {
                        LOG.log(WARNING, "Native key import failed for {0}; discarding the {1} context "
                            + "built for it. The thread keeps the keys it had.", filePath, fheScheme);
                        restored.close();
                        throw e;
                    }
                }
            }

            // Install. Neither step below throws in practice, but if the first one did, the native
            // context built above would otherwise leak.
            try {
                if (paillierKeyPair != null) {
                    init(paillierKeyPair);
                }
            } catch (RuntimeException e) {
                if (restored != null) {
                    restored.close();
                }
                throw e;
            }
            if (restored != null) {
                try {
                    closeExistingFhe();
                } finally {
                    fheInstance.set(restored);
                }
                LOG.log(INFO, "{0} context ready: polyModulusDegree={1}, restored from {2}",
                    fheScheme, bundle.getPolyModulusDegree(), filePath);
            }

            // Outside the FHE branch on purpose. This INFO used to sit inside it, so loading a
            // Paillier-only bundle logged the export but never the load: the log showed keys
            // leaving the process and never coming back. Restoring keys is a main event whichever
            // backends the bundle carries.
            LOG.log(INFO, "Key bundle loaded from {0}: paillier={1}, fheScheme={2}, nativeState={3} bytes",
                filePath,
                paillierKeyPair != null ? "yes" : "no",
                fheScheme != null ? fheScheme : "none",
                restoredState != null ? restoredState.length : 0);
        } catch (FheException e) {
            throw e;
        } catch (Exception e) {
            throw new FheException("Key import failed", e);
        }
    }

    // ── Lifecycle ─────────────────────────────────────────────

    /**
     * Clears all thread-local state, releasing Paillier keys and
     * closing the native FHE context if present.
     */
    @AIIdempotent(reason = "ThreadLocal.remove() and FheContext.close() are both safe to call when no state is present")
    public static void clear() {
        LOG.log(DEBUG, "Clearing all BlindBean state held by thread {0}", Thread.currentThread().getName());
        paillierInstance.remove();
        closeExistingFhe();
    }

    /**
     * The first 4 bytes of the key tag, as hex.
     *
     * <p>The tag is a public generation identifier, derived from the public modulus, so it carries
     * no secret. It is truncated anyway: 4 bytes is enough to tell two generations apart in a log
     * while staying useless as a fingerprint of anything else.
     */
    private static String tagOf(PaillierMath math) {
        byte[] tag = math.keyTag();
        StringBuilder sb = new StringBuilder(8);
        for (int i = 0; i < Math.min(4, tag.length); i++) {
            sb.append(String.format("%02x", tag[i]));
        }
        return sb.toString();
    }

    private static long millisSince(long startNanos) {
        return (System.nanoTime() - startNanos) / 1_000_000L;
    }

    private static void closeExistingFhe() {
        FheContext existing = fheInstance.get();
        if (existing != null) {
            LOG.log(DEBUG, "Closing the {0} context held by thread {1}",
                existing.scheme(), Thread.currentThread().getName());
            existing.close();
            fheInstance.remove();
        }
    }

    // ── Async support — snapshot / restore ────────────────────────────────

    /**
     * Captures the calling thread's Paillier and FHE context references.
     * Used by {@code BlindAsync} to propagate context across virtual-thread boundaries.
     */
    public record Snapshot(@Nullable PaillierMath paillier, @Nullable FheContext fhe) {}

    /**
     * Returns a snapshot of the current thread's cryptographic context.
     * Both fields may be {@code null} if not initialized on this thread.
     */
    public static Snapshot snapshot() {
        Snapshot snapshot = new Snapshot(paillierInstance.get(), fheInstance.get());
        FheContext capturedFhe = snapshot.fhe();
        LOG.log(DEBUG, "Snapshot taken on thread {0}: paillier={1}, fhe={2}",
            Thread.currentThread().getName(),
            snapshot.paillier() != null,
            capturedFhe != null ? capturedFhe.scheme() : "none");
        return snapshot;
    }

    /**
     * Installs a previously captured snapshot on the current thread.
     * Does not close or replace any existing FHE context on this thread —
     * call {@link #clear()} first if that is needed.
     */
    public static void restore(Snapshot snapshot) {
        FheContext incomingFhe = snapshot.fhe();
        LOG.log(DEBUG, "Restoring snapshot onto thread {0}: paillier={1}, fhe={2}",
            Thread.currentThread().getName(),
            snapshot.paillier() != null,
            incomingFhe != null ? incomingFhe.scheme() : "none");
        if (snapshot.paillier() != null) {
            paillierInstance.set(snapshot.paillier());
        }
        if (snapshot.fhe() != null) {
            fheInstance.set(snapshot.fhe());
        }
    }
}
