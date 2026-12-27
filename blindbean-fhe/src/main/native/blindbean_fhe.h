#ifndef BLINDBEAN_FHE_H
#define BLINDBEAN_FHE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/**
 * Production C API for FHE (Fully Homomorphic Encryption) operations.
 * Backed by Microsoft SEAL 4.1 — supports BFV (exact integer) and CKKS (approximate real).
 * Designed as extern "C" so Java 26 Project Panama FFM can downcall via MethodHandle.
 */

// Opaque handles — point to internal C++ objects
typedef void* FheContext;
typedef void* FheCiphertext;
typedef void* FhePlaintext;

#ifdef _WIN32
  #ifdef BLINDBEAN_EXPORTS
    #define BLINDBEAN_API __declspec(dllexport)
  #else
    #define BLINDBEAN_API __declspec(dllimport)
  #endif
#else
  #define BLINDBEAN_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

// ============================================================
// Context Lifecycle
// ============================================================

/** Initializes a BFV context with the given polynomial modulus degree.
 *  Uses SEAL recommended 128-bit security parameters.
 *  Returns NULL on failure. */
BLINDBEAN_API FheContext fhe_init_bfv(uint32_t poly_modulus_degree);

/** Initializes a CKKS context with the given polynomial modulus degree and scale.
 *  Returns NULL on failure. */
BLINDBEAN_API FheContext fhe_init_ckks(uint32_t poly_modulus_degree, double scale);

/** Destroys the context and frees all associated memory. */
BLINDBEAN_API void fhe_destroy_context(FheContext ctx);

// ============================================================
// BFV — Exact Integer Encryption
// ============================================================

/** Encrypts a 64-bit integer using BFV. Returns NULL on failure. */
BLINDBEAN_API FheCiphertext fhe_encrypt_long(FheContext ctx, int64_t value);

/* Status codes of the *_checked decrypts. A status, not a sentinel value: 0 and 0.0 are real
 * plaintexts, so the old fhe_decrypt_long / fhe_decrypt_double, which returned them on failure,
 * made a failed decrypt indistinguishable from an encrypted zero (#221). The new names are
 * deliberate: the Java bridge resolves every symbol when it loads, so a library and a jar from
 * different versions fail loudly instead of reading a value as a status. */
#define FHE_OK 0
#define FHE_ERR_ARGUMENT 1 /* NULL context, ciphertext or out pointer, or the wrong scheme */
#define FHE_ERR_SEAL 2     /* SEAL threw, e.g. a ciphertext from another parameter set */

/** Decrypts a BFV ciphertext into *out_value. Returns FHE_OK, or an FHE_ERR_* code and leaves
 *  *out_value untouched. */
BLINDBEAN_API int32_t fhe_decrypt_long_checked(FheContext ctx, FheCiphertext ct, int64_t* out_value);

/** Encrypts an array of 64-bit integers using BFV Batching. Returns NULL on failure. */
BLINDBEAN_API FheCiphertext fhe_encrypt_long_array(FheContext ctx, const int64_t* values, size_t count);

/** Decrypts a BFV ciphertext back into a 64-bit array buffer. Returns elements decoded or 0 on failure. */
BLINDBEAN_API int32_t fhe_decrypt_long_array(FheContext ctx, FheCiphertext ct, int64_t* out_values, size_t max_count);

// ============================================================
// CKKS — Approximate Real Encryption
// ============================================================

/** Encrypts a double using CKKS. Returns NULL on failure. */
BLINDBEAN_API FheCiphertext fhe_encrypt_double(FheContext ctx, double value);

/** Decrypts a CKKS ciphertext into *out_value. Returns FHE_OK, or an FHE_ERR_* code and leaves
 *  *out_value untouched. */
BLINDBEAN_API int32_t fhe_decrypt_double_checked(FheContext ctx, FheCiphertext ct, double* out_value);

// ============================================================
// Homomorphic Operations
// ============================================================

/** Homomorphically adds two ciphertexts, returning a new ciphertext.
 *  Both ciphertexts must belong to the same context. CKKS operands of different depth are
 *  brought to the lower level and its scale on a copy; the same holds for subtract and multiply. */
BLINDBEAN_API FheCiphertext fhe_add(FheContext ctx, FheCiphertext a, FheCiphertext b);

/** Homomorphically subtracts two ciphertexts, returning a new ciphertext.
 *  Both ciphertexts must belong to the same context. */
BLINDBEAN_API FheCiphertext fhe_subtract(FheContext ctx, FheCiphertext a, FheCiphertext b);

/** Homomorphically multiplies two ciphertexts, returning a new ciphertext.
 *  Automatically relinearizes after multiplication. */
BLINDBEAN_API FheCiphertext fhe_multiply(FheContext ctx, FheCiphertext a, FheCiphertext b);

/** Relinearizes a ciphertext in-place (reduces size after multiplication). */
BLINDBEAN_API void fhe_relinearize(FheContext ctx, FheCiphertext ct);

/** CKKS: rescales a ciphertext in-place (reduces scale after multiplication). */
BLINDBEAN_API void fhe_rescale(FheContext ctx, FheCiphertext ct);

// ============================================================
// Key Management
// ============================================================

/** Exports SecretKey, PublicKey, and RelinKeys into a given binary buffer. */
BLINDBEAN_API int32_t fhe_export_keys(FheContext ctx, uint8_t* out_buf, size_t* out_len);

/** Re-initializes SEAL configurations bypassing randomization using existing native Keys. */
BLINDBEAN_API int32_t fhe_import_keys(FheContext ctx, const uint8_t* buf, size_t len);

// ============================================================
// Diagnostics
// ============================================================

/** Computes the remaining noise budget (in bits) for a BFV ciphertext.
 *  Returns 0 if the ciphertext is too noisy to decrypt correctly.
 *  For CKKS, always returns -1 (noise budget is not a meaningful concept). */
BLINDBEAN_API int32_t fhe_noise_budget(FheContext ctx, FheCiphertext ct);

// ============================================================
// Serialization
// ============================================================

/** Serializes a ciphertext into the caller-supplied buffer.
 *  On entry, *out_len must contain the buffer capacity.
 *  On exit, *out_len contains the actual bytes written.
 *  Returns 0 on success, -1 if the buffer is too small. */
BLINDBEAN_API int32_t fhe_serialize_ciphertext(FheContext ctx, FheCiphertext ct,
                                  uint8_t* out_buf, size_t* out_len);

/** Deserializes a ciphertext from a byte buffer. Returns NULL on failure. */
BLINDBEAN_API FheCiphertext fhe_deserialize_ciphertext(FheContext ctx,
                                          const uint8_t* buf, size_t len);

// ============================================================
// Memory Management
// ============================================================

/** Frees a ciphertext handle. */
BLINDBEAN_API void fhe_free_ciphertext(FheCiphertext ct);

/* ---- CKKS batching --------------------------------------------------------
 * CKKS is a vector scheme; encrypting one double at a time wastes every slot but
 * the first, and forces a rotation to move a batch through the scalar path. These
 * encode the whole slot vector. CKKS holds poly_modulus_degree/2 slots (complex
 * conjugate symmetry), not poly_modulus_degree — see fhe_slot_count. */
BLINDBEAN_API FheCiphertext fhe_encrypt_double_array(FheContext ctx, const double* values, size_t count);
BLINDBEAN_API int32_t fhe_decrypt_double_array(FheContext ctx, FheCiphertext ct, double* out_values, size_t max_count);

/* ---- Parameter introspection ----------------------------------------------
 * The BFV plaintext modulus t bounds every slot: a value outside
 * [-(t-1)/2, (t-1)/2] is silently reduced mod t by SEAL's encoder, so a long[]
 * carrying real longs comes back as plausible nonsense. Java needs t in order to
 * reject those inputs instead of encrypting them. Returns 0 for CKKS, which has
 * no plaintext modulus. */
BLINDBEAN_API uint64_t fhe_plain_modulus(FheContext ctx);

/* Number of batching slots: poly_modulus_degree for BFV, half that for CKKS. */
BLINDBEAN_API uint64_t fhe_slot_count(FheContext ctx);

#ifdef __cplusplus
}
#endif

#endif // BLINDBEAN_FHE_H
