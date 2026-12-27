package se.deversity.blindbean.fhe;

import se.deversity.blindbean.annotations.Scheme;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;

import org.jspecify.annotations.Nullable;

import se.deversity.vibetags.annotations.AIContext;
import se.deversity.vibetags.annotations.AIContract;
import se.deversity.vibetags.annotations.AICore;
import se.deversity.vibetags.annotations.AIIdempotent;
import se.deversity.vibetags.annotations.AIStrictExceptions;
import se.deversity.vibetags.annotations.AIObservability;
import se.deversity.vibetags.annotations.AIPerformance;
import se.deversity.vibetags.annotations.AISecure;
import se.deversity.vibetags.annotations.AITestDriven;
import se.deversity.vibetags.annotations.AIThreadSafe;

/**
 * High-level AutoCloseable wrapper around a native FHE context.
 * Enables try-with-resources usage for deterministic cleanup of SEAL resources.
 *
 * <pre>{@code
 * try (var ctx = FheContext.bfv(8192)) {
 *     FheCiphertextNative ct = ctx.encryptLong(42L);
 *     // ... operations ...
 * }
 * }</pre>
 */
@AICore
@AIContract(reason = "Public FHE API consumed by generated BlindWrapper classes; any signature change requires processor regeneration and a major version bump")
@AIThreadSafe(strategy = AIThreadSafe.Strategy.SYNCHRONIZED,
              note = "All native FFM operations are guarded by nativeLock to prevent concurrent SEAL context access")
@AISecure(aspect = "fhe-encryption")
@AITestDriven(coverageGoal = 90, testLocation = "src/test/java/se.deversity.blindbean/fhe")
public class FheContext implements AutoCloseable {

    /**
     * Platform logging. Ciphertext bytes, plaintext values and key payloads never appear here at
     * any level; sizes, slot geometry, scheme and noise budget do. Noise budget is already a
     * declared observability signal on {@link #noiseBudget(MemorySegment)}, so it is logged
     * deliberately rather than incidentally.
     */
    private static final System.Logger LOG = System.getLogger(FheContext.class.getName());

    /**
     * Noise budget, in bits, below which a decrypt still succeeds but is worth warning about.
     *
     * <p>Purely a logging threshold: nothing is refused above 0, and the refusal boundary is
     * unchanged. Set at 10 because the measured failure in {@code load-tests/results/} went from a
     * working decrypt to 49,663-instead-of-64 across a single multiply, so the useful warning is
     * the one that fires while there is still a multiply left to reconsider.
     */
    private static final int LOW_NOISE_BUDGET_BITS = 10;

    private final MemorySegment handle;
    private final Scheme scheme;
    private final Arena arena;
    private final int polyModulusDegree;
    private final double scale;
    private volatile boolean closed = false;
    private final Object nativeLock = new Object();

    /**
     * Fingerprint of the SEAL keys currently held, stamped into every ciphertext this context
     * serializes and checked on every one it reads back ({@link se.deversity.blindbean.core.KeyTag}).
     *
     * <p>Derived from the serialized key blob rather than randomly assigned, because it has to
     * survive an {@code exportState()} / {@code importState()} round trip: a random id would be
     * regenerated on restart and the context would then reject its own ciphertexts. Computed
     * lazily — the derivation serializes every key, which is far too expensive to do in the
     * constructor of a context that may never serialize a ciphertext — and cleared by
     * {@link #importState(byte[])}, which replaces the keys underneath it.
     */
    private volatile byte @Nullable [] keyTag;

    /** Mirrors the bounds in {@code ckks_modulus_chain}, to name the problem instead of a NULL. */
    private static final double MIN_CKKS_SCALE = 0x1p30;
    private static final double MAX_CKKS_SCALE = 0x1p60;

    /** BFV plaintext modulus, fetched once. -1 = not yet asked. */
    private volatile long plainModulus = -1;

    private FheContext(MemorySegment handle, Scheme scheme, Arena arena, int polyModulusDegree, double scale) {
        if (handle.equals(MemorySegment.NULL)) {
            throw new FheException("Failed to initialize FHE context — native call returned NULL");
        }
        this.handle = handle;
        this.scheme = scheme;
        this.arena  = arena;
        this.polyModulusDegree = polyModulusDegree;
        this.scale = scale;
    }

    /** Creates a BFV context with the given polynomial modulus degree. */
    public static FheContext bfv(int polyModulusDegree) {
        MemorySegment h = initNative(() -> FheNativeBridge.fhe_init_bfv(polyModulusDegree));
        return create(h, Scheme.BFV, polyModulusDegree, 0.0);
    }

    /**
     * Creates a CKKS context with the given polynomial modulus degree and scale.
     *
     * <p>The two decide how many multiplies can be chained: two at 8192 and 2^40, seven at 16384 and
     * 2^40. Whatever they are, a single encrypted value has a range of about ±1.37e11 (2^37) after
     * the last of them. Past that it wraps, and nothing can detect it.
     *
     * @param scale between 2^30 and 2^60; 2^40 suits most uses
     * @throws FheException if the scale is outside that range, or the degree is too small to
     *         multiply even once at it
     */
    public static FheContext ckks(int polyModulusDegree, double scale) {
        // Negated so that a NaN is refused too.
        if (!(scale >= MIN_CKKS_SCALE && scale <= MAX_CKKS_SCALE)) {
            throw new FheException("CKKS scale must be between 2^30 and 2^60, got " + scale
                + ". Math.pow(2, 40) suits most uses.");
        }
        MemorySegment h = initNative(() -> FheNativeBridge.fhe_init_ckks(polyModulusDegree, scale));
        return create(h, Scheme.CKKS, polyModulusDegree, scale);
    }

    /**
     * Wraps a freshly initialized native handle. The arena is opened only once the native
     * call has succeeded, and is closed again if construction still fails (NULL handle), so
     * a rejected context — an unloadable library, or parameters SEAL refuses — cannot leak
     * a shared arena on every attempt.
     */
    private static FheContext create(MemorySegment handle, Scheme scheme, int polyModulusDegree, double scale) {
        Arena arena = Arena.ofShared();
        try {
            FheContext ctx = new FheContext(handle, scheme, arena, polyModulusDegree, scale);
            LOG.log(System.Logger.Level.DEBUG,
                "Native {0} context created: polyModulusDegree={1}, scale={2}",
                scheme, polyModulusDegree, scale);
            return ctx;
        } catch (RuntimeException e) {
            arena.close();
            throw e;
        }
    }

    /**
     * Runs a native context initializer, converting linkage failures (missing
     * or unloadable native library) into an {@link FheException} carrying the
     * guided fix-it message from {@link #nativeLoadGuidance(Throwable)}.
     */
    @AIContext(focus = "Every native context entry point must be routed through this helper so the missing-library failure — the first error most new users hit — stays actionable",
               avoids = "Calling FheNativeBridge init symbols directly from a factory, which would surface a bare UnsatisfiedLinkError with no remediation guidance")
    @AIStrictExceptions(reason = "Only linkage errors may be translated here; a genuine SEAL failure must not be disguised as a missing-library problem")
    static MemorySegment initNative(java.util.function.Supplier<MemorySegment> init) {
        try {
            return init.get();
        } catch (UnsatisfiedLinkError | ExceptionInInitializerError | NoClassDefFoundError e) {
            // The first failure most new users hit, and an environment fault rather than a
            // programming one, so it goes to the log at ERROR even though the caller also gets the
            // guidance on the exception. The guidance itself is not repeated here.
            LOG.log(System.Logger.Level.ERROR,
                "Native FHE library could not be loaded ({0}); BFV/CKKS are unavailable in this JVM. "
                + "See the FheException message for the build and -Dblindbean.native.path guidance.",
                e.getClass().getSimpleName());
            throw new FheException(nativeLoadGuidance(e), e);
        }
    }

    /**
     * Builds an actionable message for the very first failure a new user is
     * likely to hit: the native SEAL bridge could not be loaded. Explains what
     * was searched and exactly how to fix it, instead of a bare linkage error.
     */
    static String nativeLoadGuidance(Throwable cause) {
        String configured = System.getProperty("blindbean.native.path");
        String os = System.getProperty("os.name", "unknown");
        String arch = System.getProperty("os.arch", "unknown");
        StringBuilder sb = new StringBuilder(512);
        sb.append("BlindBean could not load the native FHE library (blindbean_fhe).\n");
        sb.append("  OS/arch: ").append(os).append('/').append(arch).append('\n');
        if (configured == null || configured.isBlank()) {
            sb.append("  The system property 'blindbean.native.path' is NOT set, so only java.library.path was "
                    + "searched (never the working directory).\n");
            sb.append("  Fix: pass -Dblindbean.native.path=<dir containing the built library>\n");
        } else {
            sb.append("  Searched 'blindbean.native.path' = ").append(configured)
                    .append(" (and nowhere else: a set path never falls back)\n");
            sb.append("  Fix: verify the library exists there for this OS/arch");
            if (os.toLowerCase(java.util.Locale.ROOT).contains("win")) {
                sb.append(" (MSVC builds place it under a Release/ subdirectory)");
            }
            sb.append(".\n");
        }
        sb.append("  Build it once with: cmake -S blindbean-fhe/src/main/native -B build-native "
                + "-DCMAKE_TOOLCHAIN_FILE=<vcpkg>/scripts/buildsystems/vcpkg.cmake && "
                + "cmake --build build-native --config Release\n");
        sb.append("  Docs: README.md 'Building' and docs/BUILD-AND-TEST.md.");
        String underlying = innermostMessage(cause);
        if (underlying != null) {
            sb.append("\n  Underlying error: ").append(underlying);
        }
        return sb.toString();
    }

    /**
     * The message of the deepest cause that has one. A failed load inside FheNativeBridge's static
     * initializer arrives wrapped in an ExceptionInInitializerError, whose own message is null, and
     * on every later access in a NoClassDefFoundError around that; the loader's own words, which
     * name the directory it searched, are at the bottom.
     */
    private static @Nullable String innermostMessage(@Nullable Throwable cause) {
        @Nullable String message = null;
        int depth = 0;
        for (Throwable t = cause; t != null && depth < 16; t = t.getCause(), depth++) {
            if (t.getMessage() != null) {
                message = t.getMessage();
            }
        }
        return message;
    }

    public int polyModulusDegree() { return polyModulusDegree; }
    public double scale() { return scale; }

    /** Returns the raw native handle for use with {@link FheNativeBridge}. */
    public MemorySegment handle() {
        ensureOpen();
        return handle;
    }

    /** Returns the encryption scheme of this context. */
    public Scheme scheme() {
        return scheme;
    }

    /** Encrypts a long value (BFV contexts only). */
    public MemorySegment encryptLong(long value) {
        synchronized (nativeLock) {
            ensureOpen();
            if (scheme != Scheme.BFV) {
                throw new FheException("encryptLong requires BFV context, got " + scheme);
            }
            // Same guard as encryptLongArray: the scalar path encodes through the same
            // BatchEncoder (the value lands in slot 0), so SEAL reduces an out-of-range value
            // mod t just as silently here — encryptLong(1_000_000) decrypted to a plausible
            // wrong number with no error.
            requireEncodable(value);
            MemorySegment ct = FheNativeBridge.fhe_encrypt_long(handle, value);
            if (ct.equals(MemorySegment.NULL)) {
                throw new FheException("fhe_encrypt_long returned NULL");
            }
            return ct;
        }
    }

    /** Decrypts a ciphertext to a long value (BFV contexts only). */
    public long decryptLong(MemorySegment ct) {
        synchronized (nativeLock) {
            ensureOpen();
            if (scheme != Scheme.BFV) {
                throw new FheException("decryptLong requires BFV context, got " + scheme);
            }
            requireDecryptable(ct);
            try (java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
                MemorySegment out = arena.allocate(java.lang.foreign.ValueLayout.JAVA_LONG);
                requireDecrypted("fhe_decrypt_long_checked", FheNativeBridge.fhe_decrypt_long_checked(handle, ct, out));
                return out.get(java.lang.foreign.ValueLayout.JAVA_LONG, 0);
            }
        }
    }

    /**
     * Turns a checked-decrypt status into an exception. The native side used to return 0 or 0.0 on
     * failure, which a caller could not tell from an encrypted zero (#221); SEAL's own message goes
     * to stderr from the native side, since it may describe the ciphertext but never the plaintext.
     */
    private static void requireDecrypted(String function, int status) {
        if (status == FheNativeBridge.FHE_OK) {
            return;
        }
        String reason = status == FheNativeBridge.FHE_ERR_ARGUMENT
            ? "a NULL handle or a ciphertext of the wrong scheme"
            : "SEAL rejected the ciphertext, typically one from another context or parameter set";
        throw new FheException(function + " failed (status " + status + "): " + reason);
    }

    /**
     * BFV plaintext modulus {@code t}. Every slot is a value mod {@code t}; 0 for CKKS, which has
     * no plaintext modulus. Cached — it is fixed for the life of the context.
     */
    public long plainModulus() {
        long t = plainModulus;
        if (t == -1) {
            synchronized (nativeLock) {
                ensureOpen();
                t = FheNativeBridge.fhe_plain_modulus(handle);
                plainModulus = t;
            }
        }
        return t;
    }

    /** Batching slots available: {@code polyModulusDegree} for BFV, half that for CKKS. */
    public long slotCount() {
        synchronized (nativeLock) {
            ensureOpen();
            return FheNativeBridge.fhe_slot_count(handle);
        }
    }

    /**
     * Largest magnitude a BFV slot can carry, i.e. {@code (t-1)/2}. Values outside
     * {@code [-maxSlotValue, +maxSlotValue]} cannot be represented.
     */
    public long maxSlotValue() {
        return (plainModulus() - 1) / 2;
    }

    /**
     * Rejects values a BFV slot cannot hold.
     *
     * <p>This exists because SEAL does not. {@code BatchEncoder::encode} reduces an out-of-range
     * value mod {@code t} without complaint, so a {@code long[]} carrying real longs came back as
     * plausible nonsense — 1,000,000 decrypted to -32,193 — with no exception and no noise-budget
     * warning. Worse, a single out-of-range entry corrupted <em>every other slot in the vector</em>,
     * not just its own. The default parameters give a 20-bit {@code t}, so the usable range is only
     * about ±516,000: a "long" array is really a 20-bit int array, and silently lying about it is
     * the worst of the available options.
     */
    private void requireEncodable(long[] values) {
        long max = maxSlotValue();
        for (int i = 0; i < values.length; i++) {
            if (values[i] > max || values[i] < -max) {
                throw new FheException(
                    "BFV slot " + i + " holds " + values[i] + ", which this context cannot represent: "
                    + "the plaintext modulus is " + plainModulus() + ", so a slot carries only "
                    + "[-" + max + ", " + max + "]. SEAL would have reduced it mod t and returned a "
                    + "plausible wrong number instead of failing — and corrupted the other slots with "
                    + "it. Scale the value down, or raise the plaintext modulus.");
            }
        }
    }

    /** Scalar twin of {@link #requireEncodable(long[])} for the {@code encryptLong} path. */
    private void requireEncodable(long value) {
        long max = maxSlotValue();
        if (value > max || value < -max) {
            throw new FheException(
                "BFV cannot represent " + value + ": the plaintext modulus is " + plainModulus()
                + ", so a value carries only [-" + max + ", " + max + "]. SEAL would have reduced "
                + "it mod t and returned a plausible wrong number instead of failing. Scale the "
                + "value down, or raise the plaintext modulus.");
        }
    }

    /** Encrypts a long[] block directly into a single SIMD BFV Batch Ciphertext. */
    @AIPerformance
    public MemorySegment encryptLongArray(long[] values) {
        synchronized (nativeLock) {
            ensureOpen();
            if (scheme != Scheme.BFV) {
                throw new FheException("encryptLongArray requires BFV context, got " + scheme);
            }
            requireEncodable(values);
            try (java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
                java.lang.foreign.MemorySegment arrayBuffer = arena.allocateFrom(java.lang.foreign.ValueLayout.JAVA_LONG, values);
                MemorySegment ct = FheNativeBridge.fhe_encrypt_long_array(handle, arrayBuffer, values.length);
                if (ct.equals(MemorySegment.NULL)) {
                    throw new FheException("fhe_encrypt_long_array returned NULL. Matrix may be too large.");
                }
                return ct;
            }
        }
    }

    /**
     * Encrypts a double[] into a single CKKS ciphertext, one value per slot.
     *
     * <p>CKKS is a vector scheme, but the bridge only ever exposed the scalar path — so every
     * ciphertext wasted all but one of its {@code degree/2} slots, and a CKKS key rotation could
     * only carry slot 0.
     */
    public MemorySegment encryptDoubleArray(double[] values) {
        synchronized (nativeLock) {
            ensureOpen();
            if (scheme != Scheme.CKKS) {
                throw new FheException("encryptDoubleArray requires CKKS context, got " + scheme);
            }
            try (java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
                java.lang.foreign.MemorySegment buf =
                        arena.allocateFrom(java.lang.foreign.ValueLayout.JAVA_DOUBLE, values);
                MemorySegment ct = FheNativeBridge.fhe_encrypt_double_array(handle, buf, values.length);
                if (ct.equals(MemorySegment.NULL)) {
                    throw new FheException(
                        "fhe_encrypt_double_array returned NULL — " + values.length
                        + " values against " + slotCount() + " slots.");
                }
                return ct;
            }
        }
    }

    /** Decrypts a CKKS ciphertext into its full slot vector. Approximate, as CKKS always is. */
    public double[] decryptDoubleArray(MemorySegment ct) {
        synchronized (nativeLock) {
            ensureOpen();
            if (scheme != Scheme.CKKS) {
                throw new FheException("decryptDoubleArray requires CKKS context, got " + scheme);
            }
            try (java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
                long slots = slotCount();
                java.lang.foreign.MemorySegment out =
                        arena.allocate(java.lang.foreign.ValueLayout.JAVA_DOUBLE, slots);
                int n = FheNativeBridge.fhe_decrypt_double_array(handle, ct, out, slots);
                if (n <= 0) {
                    throw new FheException("fhe_decrypt_double_array returned no slots");
                }
                double[] result = new double[n];
                java.lang.foreign.MemorySegment.copy(
                        out, java.lang.foreign.ValueLayout.JAVA_DOUBLE, 0, result, 0, n);
                return result;
            }
        }
    }

    /** Decrypts a single SIMD BFV Batch Ciphertext into a long[] block. */
    public long[] decryptLongArray(MemorySegment ct) {
        synchronized (nativeLock) {
            ensureOpen();
            if (scheme != Scheme.BFV) {
                throw new FheException("decryptLongArray requires BFV context, got " + scheme);
            }
            requireDecryptable(ct);
            try (java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
                // BFV batching exposes exactly polyModulusDegree slots; a fixed-size buffer
                // would silently drop the tail of the batch on larger contexts.
                long slots = polyModulusDegree;
                java.lang.foreign.MemorySegment outBuffer =
                        arena.allocate(java.lang.foreign.ValueLayout.JAVA_LONG, slots);
                int count = FheNativeBridge.fhe_decrypt_long_array(handle, ct, outBuffer, slots);
                // A batch always has polyModulusDegree slots, so 0 is the native failure signal,
                // not an empty result. It used to come back as an empty array (#221).
                if (count <= 0) {
                    throw new FheException("fhe_decrypt_long_array returned no slots: the ciphertext "
                        + "could not be decrypted under this context");
                }
                return outBuffer.asSlice(0, count * 8L).toArray(java.lang.foreign.ValueLayout.JAVA_LONG);
            }
        }
    }

    /** Encrypts a double value (CKKS contexts only). */
    public MemorySegment encryptDouble(double value) {
        synchronized (nativeLock) {
            ensureOpen();
            if (scheme != Scheme.CKKS) {
                throw new FheException("encryptDouble requires CKKS context, got " + scheme);
            }
            MemorySegment ct = FheNativeBridge.fhe_encrypt_double(handle, value);
            if (ct.equals(MemorySegment.NULL)) {
                throw new FheException("fhe_encrypt_double returned NULL");
            }
            return ct;
        }
    }

    /** Decrypts a ciphertext to a double value (CKKS contexts only). */
    public double decryptDouble(MemorySegment ct) {
        synchronized (nativeLock) {
            ensureOpen();
            if (scheme != Scheme.CKKS) {
                throw new FheException("decryptDouble requires CKKS context, got " + scheme);
            }
            try (java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
                MemorySegment out = arena.allocate(java.lang.foreign.ValueLayout.JAVA_DOUBLE);
                requireDecrypted("fhe_decrypt_double_checked", FheNativeBridge.fhe_decrypt_double_checked(handle, ct, out));
                return out.get(java.lang.foreign.ValueLayout.JAVA_DOUBLE, 0);
            }
        }
    }

    /** Exports the underlying SEAL keys natively. */
    public byte[] exportState() {
        synchronized (nativeLock) {
            ensureOpen();
            try (java.lang.foreign.Arena a = java.lang.foreign.Arena.ofConfined()) {
                java.lang.foreign.MemorySegment lenSeg = a.allocate(java.lang.foreign.ValueLayout.JAVA_LONG);
                lenSeg.set(java.lang.foreign.ValueLayout.JAVA_LONG, 0, 0L);

                FheNativeBridge.fhe_export_keys(handle, java.lang.foreign.MemorySegment.NULL, lenSeg);
                long requiredSize = lenSeg.get(java.lang.foreign.ValueLayout.JAVA_LONG, 0);

                if (requiredSize <= 0) {
                    throw new FheException("Failed to query serialization size for key export");
                }

                java.lang.foreign.MemorySegment buf = a.allocate(requiredSize);
                lenSeg.set(java.lang.foreign.ValueLayout.JAVA_LONG, 0, requiredSize);

                int rc = FheNativeBridge.fhe_export_keys(handle, buf, lenSeg);
                if (rc != 0) {
                    throw new FheException("Key export failed", rc);
                }

                long actualLen = lenSeg.get(java.lang.foreign.ValueLayout.JAVA_LONG, 0);
                return buf.asSlice(0, actualLen).toArray(java.lang.foreign.ValueLayout.JAVA_BYTE);
            }
        }
    }

    /**
     * Reloads the underlying SEAL keys natively.
     *
     * <p>All or nothing: if any key in {@code data} fails to load, this throws and the context keeps
     * exactly the keys it had, so a later {@link #exportState()} still writes a consistent set.
     */
    public void importState(byte[] data) {
        synchronized (nativeLock) {
            ensureOpen();
            try (java.lang.foreign.Arena a = java.lang.foreign.Arena.ofConfined()) {
                java.lang.foreign.MemorySegment buf = a.allocateFrom(java.lang.foreign.ValueLayout.JAVA_BYTE, data);
                int rc = FheNativeBridge.fhe_import_keys(handle, buf, data.length);
                if (rc != 0) {
                    throw new FheException("Key import failed", rc);
                }
                // The keys just changed underneath the fingerprint; recompute it on next use, or
                // this context would keep stamping ciphertexts with the retired generation's tag.
                keyTag = null;
            }
        }
    }

    /**
     * Fingerprint of this context's key generation — a one-way digest of the serialized keys, not
     * key material. Stable across an export/import round trip, so a context that reloads a key
     * file still recognises the ciphertexts it wrote before the restart.
     */
    public byte[] keyTag() {
        byte[] tag = keyTag;
        if (tag == null) {
            synchronized (nativeLock) {
                tag = keyTag;
                if (tag == null) {
                    tag = se.deversity.blindbean.core.KeyTag.derive(exportState());
                    keyTag = tag;
                }
            }
        }
        return tag.clone();
    }

    /**
     * Homomorphic addition of two ciphertexts.
     *
     * <p>CKKS operands may have been multiplied a different number of times: the native side lowers
     * the fresher one to the other's level and scale on a copy, so {@code a * b + c} works.
     */
    public MemorySegment add(MemorySegment a, MemorySegment b) {
        synchronized (nativeLock) {
            ensureOpen();
            MemorySegment result = FheNativeBridge.fhe_add(handle, a, b);
            if (result.equals(MemorySegment.NULL)) {
                throw new FheException("fhe_add returned NULL");
            }
            return result;
        }
    }

    /** Homomorphic subtraction of two ciphertexts. CKKS operands may differ in depth, as in {@link #add}. */
    public MemorySegment subtract(MemorySegment a, MemorySegment b) {
        synchronized (nativeLock) {
            ensureOpen();
            MemorySegment result = FheNativeBridge.fhe_subtract(handle, a, b);
            if (result.equals(MemorySegment.NULL)) {
                throw new FheException("fhe_subtract returned NULL");
            }
            return result;
        }
    }

    /**
     * Homomorphic multiplication of two ciphertexts.
     * The result is automatically relinearized (both BFV and CKKS) to reduce ciphertext
     * size back to two components, and rescaled (CKKS only) to maintain the scale invariant.
     * Without relinearization, repeated multiplications grow the ciphertext degree and
     * exhaust the noise budget far faster.
     *
     * <p>CKKS operands may differ in depth, as in {@link #add}. Each CKKS multiply uses one level of
     * the modulus chain; {@link #ckks} says how many there are.
     *
     * @throws FheException if SEAL refuses, which for CKKS usually means the levels are used up
     */
    @AIPerformance
    public MemorySegment multiply(MemorySegment a, MemorySegment b) {
        synchronized (nativeLock) {
            ensureOpen();
            MemorySegment result = FheNativeBridge.fhe_multiply(handle, a, b);
            if (result.equals(MemorySegment.NULL)) {
                throw new FheException(scheme == Scheme.CKKS
                    ? "fhe_multiply returned NULL. The usual cause is depth: CKKS allows two chained "
                        + "multiplications at degree 8192 and scale 2^40, and an operand has already been "
                        + "through all it can take. Multiply the short factors together first (a*b and "
                        + "c*d, then the two products), use degree 16384, or decrypt and re-encrypt to "
                        + "start over. SEAL's reason is on stderr."
                    : "fhe_multiply returned NULL");
            }
            // Relinearize: reduces degree-2 ciphertext back to degree-1 (both BFV and CKKS).
            FheNativeBridge.fhe_relinearize(handle, result);
            // Rescale: CKKS only — divides the ciphertext modulus by the scale factor to
            // prevent accumulated scale growth over a chain of multiplications.
            if (scheme == Scheme.CKKS) {
                FheNativeBridge.fhe_rescale(handle, result);
            }
            return result;
        }
    }

    /** Returns the remaining noise budget in bits (BFV only; returns -1 for CKKS). */
    @AIObservability(metrics = {"fhe.noise_budget"},
                     note = "Noise budget drives correctness alerts — dashboards fire when budget drops below safe threshold; do not remove or rename this method")
    public int noiseBudget(MemorySegment ct) {
        synchronized (nativeLock) {
            ensureOpen();
            return FheNativeBridge.fhe_noise_budget(handle, ct);
        }
    }

    /**
     * Set {@code blindbean.noise.guard=false} to decrypt a BFV ciphertext whose noise budget is
     * exhausted instead of refusing it. There is exactly one honest reason to: you are deliberately
     * studying the corruption. It is not a performance switch worth flipping — the budget check is
     * one native call against a decryption that costs far more.
     *
     * <p>Read <em>per call</em>, not cached in a static. A static would only honour the flag when it
     * was set before this class first loaded — so a JVM {@code -D} would work but a programmatic
     * {@code System.setProperty} silently would not, which is a trap, and it would leave the
     * guard-off path untestable. A property lookup is a map read against a decryption that costs
     * milliseconds.
     */
    private static boolean noiseGuardEnabled() {
        return !"false".equalsIgnoreCase(System.getProperty("blindbean.noise.guard"));
    }

    /**
     * Refuses to decrypt a BFV ciphertext whose noise budget is spent.
     *
     * <p>Every homomorphic operation consumes noise budget. At zero, SEAL does not fail — it returns
     * a plausible wrong number. Measured at the default parameters, the fifth chained multiplication
     * decrypted to 49,663 where 64 was expected, with no exception and no warning
     * ({@code load-tests/results/}). That is the last place in this library where wrong data could
     * still be handed back in silence, and it is the same failure shape as the key-rotation
     * corruption and the BFV slot wrap: the computation is finished, the answer is garbage, and
     * nothing says so.
     *
     * <p>So it is refused. A caller who chains multiplies must watch {@link #noiseBudget}; if they
     * do not, this tells them, rather than their users finding out from the data.
     *
     * <p>CKKS has no noise budget (the native call returns -1) — its failure mode is precision
     * decay, not a cliff, and it cannot be detected this way.
     */
    private void requireDecryptable(MemorySegment ct) {
        if (!noiseGuardEnabled() || scheme != Scheme.BFV) {
            return;
        }
        int budget = FheNativeBridge.fhe_noise_budget(handle, ct);
        LOG.log(System.Logger.Level.DEBUG, "BFV noise budget before decrypt: {0} bits", budget);

        // A budget that is positive but nearly spent is the interesting operational signal: the
        // next multiply is likely to cross into the range where SEAL returns a plausible wrong
        // number. Nothing is refused here, so without a WARNING the caller gets no notice at all
        // until the decrypt that fails.
        if (budget > 0 && budget < LOW_NOISE_BUDGET_BITS) {
            LOG.log(System.Logger.Level.WARNING,
                "BFV noise budget down to {0} bits (warn below {1}). Another multiply will likely "
                + "exhaust it; additions are nearly free, or raise the polynomial modulus degree.",
                budget, LOW_NOISE_BUDGET_BITS);
        }

        if (budget <= 0) {
            // Logged as well as thrown: this is the silent-corruption boundary, and an operator
            // watching logs should see it even when the caller catches the exception.
            LOG.log(System.Logger.Level.WARNING,
                "Refusing to decrypt a BFV ciphertext with {0} bits of noise budget left; SEAL "
                + "would have returned a plausible WRONG number instead of failing.", budget);

            throw new FheException(
                "Noise budget exhausted (" + budget + " bits): this ciphertext no longer decrypts to "
                + "a meaningful value. Every homomorphic operation spends budget, and multiplies "
                + "spend most of it — at the default parameters BFV survives about four chained "
                + "multiplications. SEAL would have returned a plausible WRONG number here rather "
                + "than failing, which is why this is refused instead.\n"
                + "Watch FheContext.noiseBudget() as you chain operations, raise the polynomial "
                + "modulus degree to buy more depth, or restructure to use fewer multiplies "
                + "(additions are nearly free). To decrypt it anyway, set "
                + "-Dblindbean.noise.guard=false.");
        }
    }

    /**
     * Reads a serialized SEAL ciphertext back into a native handle, NULL if SEAL rejects it.
     *
     * <p>Runs under {@code nativeLock} because SEAL validates the bytes against this context: a
     * {@code close()} on another thread used to free the context in the middle of that and crash the
     * JVM. Package-private; {@link FheCiphertextNative#deserialize} is the public way in.
     *
     * @param buf a native segment of {@code len} bytes, filled by the caller so the copy happens
     *            outside the lock
     */
    MemorySegment deserializeCiphertext(MemorySegment buf, long len) {
        synchronized (nativeLock) {
            ensureOpen();
            return FheNativeBridge.fhe_deserialize_ciphertext(handle, buf, len);
        }
    }

    /** Frees a ciphertext handle. */
    public void freeCiphertext(MemorySegment ct) {
        synchronized (nativeLock) {
            FheNativeBridge.fhe_free_ciphertext(ct);
        }
    }

    private void ensureOpen() {
        if (closed) {
            throw new FheException("FheContext has been closed");
        }
    }

    @AIIdempotent(reason = "Guarded by closed flag; subsequent calls after first close() are no-ops")
    @Override
    public void close() {
        synchronized (nativeLock) {
            if (!closed) {
                closed = true;
                FheNativeBridge.fhe_destroy_context(handle);
                arena.close();
            }
        }
    }
}
