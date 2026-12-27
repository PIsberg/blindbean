#include "blindbean_fhe.h"

#include <seal/seal.h>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <vector>

// ============================================================
// Internal context structure — hidden behind the opaque handle
// ============================================================

struct BlindBeanContext {
    std::shared_ptr<seal::SEALContext> sealCtx;
    std::unique_ptr<seal::Encryptor>   encryptor;
    std::unique_ptr<seal::Decryptor>   decryptor;
    std::unique_ptr<seal::Evaluator>   evaluator;
    std::unique_ptr<seal::KeyGenerator> keygen;
    seal::PublicKey   publicKey;
    seal::SecretKey   secretKey;
    seal::RelinKeys   relinKeys;
    double            scale;     // CKKS scale; 0 for BFV
    bool              isCkks;
};

// ============================================================
// Context Lifecycle
// ============================================================

extern "C" FheContext fhe_init_bfv(uint32_t poly_modulus_degree) {
    try {
        seal::EncryptionParameters parms(seal::scheme_type::bfv);
        parms.set_poly_modulus_degree(poly_modulus_degree);
        parms.set_coeff_modulus(seal::CoeffModulus::BFVDefault(poly_modulus_degree));
        parms.set_plain_modulus(seal::PlainModulus::Batching(poly_modulus_degree, 20));

        auto sealCtx = std::make_shared<seal::SEALContext>(parms);
        if (!sealCtx->parameters_set()) {
            fprintf(stderr, "[SEAL] BFV parameter validation failed\n");
            return nullptr;
        }

        auto* ctx = new BlindBeanContext();
        ctx->sealCtx = sealCtx;
        ctx->isCkks  = false;
        ctx->scale   = 0.0;

        ctx->keygen = std::make_unique<seal::KeyGenerator>(*sealCtx);
        ctx->secretKey = ctx->keygen->secret_key();
        ctx->keygen->create_public_key(ctx->publicKey);
        ctx->keygen->create_relin_keys(ctx->relinKeys);

        ctx->encryptor = std::make_unique<seal::Encryptor>(*sealCtx, ctx->publicKey);
        ctx->decryptor = std::make_unique<seal::Decryptor>(*sealCtx, ctx->secretKey);
        ctx->evaluator = std::make_unique<seal::Evaluator>(*sealCtx);

        return static_cast<FheContext>(ctx);
    } catch (const std::exception& e) {
        fprintf(stderr, "[SEAL] fhe_init_bfv error: %s\n", e.what());
        return nullptr;
    }
}

// Bits a value has to itself at the last level, sign included: +-2^37, about 1.37e11.
static constexpr int    kCkksHeadroomBits = 38;
static constexpr int    kCkksSpecialBits  = 60;
// The base is two primes rather than one, because a single prime is capped at 60 bits.
static constexpr size_t kCkksBasePrimes   = 2;

// Builds the CKKS modulus chain {base, base, level, ..., level, special} for a scale.
//
// Every multiply consumes one level prime, so those match the scale: a rescale then divides by what
// the multiply added, and the scale stays put however deep the circuit goes. What is left after the
// last multiply is the base, and scale + headroom bits there are what keep a result from wrapping.
// The old fixed {60,40,40,60} left 20 bits at scale 2^40, so 1000 * 1000 * 1 came back as -48,576.
//
// The total stays within SEAL's bound for 128-bit security at this degree, the one BFVDefault uses.
static std::vector<seal::Modulus> ckks_modulus_chain(uint32_t degree, double scale) {
    // Below 2^30 the noise is visible in the result; above 2^60 no prime can match the scale.
    // Written so that a NaN fails.
    if (!(scale >= 1073741824.0 && scale <= 1152921504606846976.0)) {
        throw std::invalid_argument("CKKS scale must be between 2^30 and 2^60");
    }
    const int scaleBits = static_cast<int>(std::lround(std::log2(scale)));
    const int baseBits  = scaleBits + kCkksHeadroomBits;
    const int available = seal::CoeffModulus::MaxBitCount(degree) - kCkksSpecialBits - baseBits;
    const int levels    = available / scaleBits;
    if (available < 0 || levels < 1) {
        throw std::invalid_argument("polynomial modulus degree too small for a CKKS multiply at this scale");
    }

    std::vector<int> bits{ (baseBits + 1) / 2, baseBits / 2 };
    bits.insert(bits.end(), static_cast<size_t>(levels), scaleBits);
    bits.push_back(kCkksSpecialBits);
    return seal::CoeffModulus::Create(degree, bits);
}

extern "C" FheContext fhe_init_ckks(uint32_t poly_modulus_degree, double scale) {
    try {
        seal::EncryptionParameters parms(seal::scheme_type::ckks);
        parms.set_poly_modulus_degree(poly_modulus_degree);
        parms.set_coeff_modulus(ckks_modulus_chain(poly_modulus_degree, scale));

        auto sealCtx = std::make_shared<seal::SEALContext>(parms);
        if (!sealCtx->parameters_set()) {
            fprintf(stderr, "[SEAL] CKKS parameter validation failed\n");
            return nullptr;
        }

        auto* ctx = new BlindBeanContext();
        ctx->sealCtx = sealCtx;
        ctx->isCkks  = true;
        ctx->scale   = scale;

        ctx->keygen = std::make_unique<seal::KeyGenerator>(*sealCtx);
        ctx->secretKey = ctx->keygen->secret_key();
        ctx->keygen->create_public_key(ctx->publicKey);
        ctx->keygen->create_relin_keys(ctx->relinKeys);

        ctx->encryptor = std::make_unique<seal::Encryptor>(*sealCtx, ctx->publicKey);
        ctx->decryptor = std::make_unique<seal::Decryptor>(*sealCtx, ctx->secretKey);
        ctx->evaluator = std::make_unique<seal::Evaluator>(*sealCtx);

        return static_cast<FheContext>(ctx);
    } catch (const std::exception& e) {
        fprintf(stderr, "[SEAL] fhe_init_ckks error: %s\n", e.what());
        return nullptr;
    }
}

extern "C" void fhe_destroy_context(FheContext handle) {
    if (handle) {
        auto* ctx = static_cast<BlindBeanContext*>(handle);
        delete ctx;
    }
}

// ============================================================
// BFV — Exact Integer Encryption
// ============================================================

extern "C" FheCiphertext fhe_encrypt_long(FheContext handle, int64_t value) {
    try {
        auto* ctx = static_cast<BlindBeanContext*>(handle);
        if (!ctx || ctx->isCkks) return nullptr;

        // Encode the single int64 into a plaintext using BatchEncoder
        seal::BatchEncoder encoder(*ctx->sealCtx);
        size_t slot_count = encoder.slot_count();
        std::vector<int64_t> pod(slot_count, 0);
        pod[0] = value;

        seal::Plaintext plain;
        encoder.encode(pod, plain);

        auto* ct = new seal::Ciphertext();
        ctx->encryptor->encrypt(plain, *ct);
        return static_cast<FheCiphertext>(ct);
    } catch (const std::exception& e) {
        fprintf(stderr, "[SEAL] fhe_encrypt_long error: %s\n", e.what());
        return nullptr;
    }
}

extern "C" int32_t fhe_decrypt_long_checked(FheContext handle, FheCiphertext ctHandle, int64_t* out_value) {
    try {
        auto* ctx = static_cast<BlindBeanContext*>(handle);
        auto* ct  = static_cast<seal::Ciphertext*>(ctHandle);
        if (!ctx || !ct || ctx->isCkks || !out_value) return FHE_ERR_ARGUMENT;

        seal::Plaintext plain;
        ctx->decryptor->decrypt(*ct, plain);

        seal::BatchEncoder encoder(*ctx->sealCtx);
        std::vector<int64_t> result;
        encoder.decode(plain, result);
        if (result.empty()) return FHE_ERR_SEAL;
        *out_value = result[0];
        return FHE_OK;
    } catch (const std::exception& e) {
        fprintf(stderr, "[SEAL] fhe_decrypt_long_checked error: %s\n", e.what());
        return FHE_ERR_SEAL;
    }
}

extern "C" FheCiphertext fhe_encrypt_long_array(FheContext handle, const int64_t* values, size_t count) {
    try {
        auto* ctx = static_cast<BlindBeanContext*>(handle);
        if (!ctx || ctx->isCkks || !values || count == 0) return nullptr;

        seal::BatchEncoder encoder(*ctx->sealCtx);
        size_t slot_count = encoder.slot_count();
        if (count > slot_count) {
            fprintf(stderr, "[SEAL] batch exceeds max slot count (%zu > %zu)\n", count, slot_count);
            return nullptr;
        }

        std::vector<int64_t> pod(slot_count, 0);
        std::memcpy(pod.data(), values, count * sizeof(int64_t));

        seal::Plaintext plain;
        encoder.encode(pod, plain);

        auto* ct = new seal::Ciphertext();
        ctx->encryptor->encrypt(plain, *ct);
        return static_cast<FheCiphertext>(ct);
    } catch (const std::exception& e) {
        fprintf(stderr, "[SEAL] fhe_encrypt_long_array error: %s\n", e.what());
        return nullptr;
    }
}

extern "C" int32_t fhe_decrypt_long_array(FheContext handle, FheCiphertext ctHandle, int64_t* out_values, size_t max_count) {
    try {
        auto* ctx = static_cast<BlindBeanContext*>(handle);
        auto* ct  = static_cast<seal::Ciphertext*>(ctHandle);
        if (!ctx || !ct || ctx->isCkks || !out_values) return 0;

        seal::Plaintext plain;
        ctx->decryptor->decrypt(*ct, plain);

        seal::BatchEncoder encoder(*ctx->sealCtx);
        std::vector<int64_t> result;
        encoder.decode(plain, result);

        size_t copy_count = std::min(result.size(), max_count);
        std::memcpy(out_values, result.data(), copy_count * sizeof(int64_t));
        return static_cast<int32_t>(copy_count);
    } catch (const std::exception& e) {
        fprintf(stderr, "[SEAL] fhe_decrypt_long_array error: %s\n", e.what());
        return 0;
    }
}

// ============================================================
// CKKS — Approximate Real Encryption
// ============================================================

extern "C" FheCiphertext fhe_encrypt_double(FheContext handle, double value) {
    try {
        auto* ctx = static_cast<BlindBeanContext*>(handle);
        if (!ctx || !ctx->isCkks) return nullptr;

        seal::CKKSEncoder encoder(*ctx->sealCtx);
        seal::Plaintext plain;
        encoder.encode(value, ctx->scale, plain);

        auto* ct = new seal::Ciphertext();
        ctx->encryptor->encrypt(plain, *ct);
        return static_cast<FheCiphertext>(ct);
    } catch (const std::exception& e) {
        fprintf(stderr, "[SEAL] fhe_encrypt_double error: %s\n", e.what());
        return nullptr;
    }
}

extern "C" int32_t fhe_decrypt_double_checked(FheContext handle, FheCiphertext ctHandle, double* out_value) {
    try {
        auto* ctx = static_cast<BlindBeanContext*>(handle);
        auto* ct  = static_cast<seal::Ciphertext*>(ctHandle);
        if (!ctx || !ct || !ctx->isCkks || !out_value) return FHE_ERR_ARGUMENT;

        seal::Plaintext plain;
        ctx->decryptor->decrypt(*ct, plain);

        seal::CKKSEncoder encoder(*ctx->sealCtx);
        std::vector<double> result;
        encoder.decode(plain, result);
        if (result.empty()) return FHE_ERR_SEAL;
        *out_value = result[0];
        return FHE_OK;
    } catch (const std::exception& e) {
        fprintf(stderr, "[SEAL] fhe_decrypt_double_checked error: %s\n", e.what());
        return FHE_ERR_SEAL;
    }
}

// ============================================================
// Homomorphic Operations
// ============================================================

static size_t ckks_level(const BlindBeanContext& ctx, const seal::Ciphertext& ct) {
    auto data = ctx.sealCtx->get_context_data(ct.parms_id());
    if (!data) throw std::invalid_argument("ciphertext does not belong to this context's parameters");
    return data->chain_index();
}

// A CKKS multiply rescales, which drops the product one level down the modulus chain and leaves it
// at scale^2/q rather than scale. SEAL combines two ciphertexts only at the same level and, for add
// and sub, the same scale, so a product and a fresh ciphertext do not mix. This lowers whichever
// operand is higher to the other's level and scale.
//
// The scale is corrected, not relabelled: multiply by 1.0 encoded at the scale that makes the
// following rescale land on the target. Overwriting scale() alone is the usual shortcut and it
// changes the value by the relative distance between the scale and the prime.
//
// Every path to a level therefore ends at one scale per level, which is what lets (a*b)*(c*d) and
// (a*b)*c be added. Works on scratch; the caller's ciphertexts are never touched.
static void ckks_align(const BlindBeanContext& ctx, const seal::Ciphertext*& a,
                       const seal::Ciphertext*& b, seal::Ciphertext& scratch) {
    if (!ctx.isCkks) return;
    const size_t levelA = ckks_level(ctx, *a);
    const size_t levelB = ckks_level(ctx, *b);
    if (levelA == levelB) return;

    const seal::Ciphertext*& higher = levelA > levelB ? a : b;
    const seal::Ciphertext&  target = levelA > levelB ? *b : *a;
    const size_t targetLevel        = levelA > levelB ? levelB : levelA;

    auto above = ctx.sealCtx->get_context_data(higher->parms_id());
    while (above->chain_index() > targetLevel + 1) above = above->next_context_data();
    ctx.evaluator->mod_switch_to(*higher, above->parms_id(), scratch);

    const double prime    = static_cast<double>(above->parms().coeff_modulus().back().value());
    const double oneScale = target.scale() * prime / scratch.scale();
    // 1.0 is rounded to a multiple of 1/oneScale, so a small oneScale would be a silent error in
    // the result. 2^20 keeps it near one part in two million; the default scale gives 2^40.
    if (!(oneScale >= 1048576.0)) {
        throw std::logic_error("CKKS scale too small to align operands of different depth");
    }

    seal::CKKSEncoder encoder(*ctx.sealCtx);
    seal::Plaintext one;
    encoder.encode(1.0, above->parms_id(), oneScale, one);
    ctx.evaluator->multiply_plain_inplace(scratch, one);
    ctx.evaluator->rescale_to_next_inplace(scratch);
    scratch.scale() = target.scale();  // equal up to double rounding, and SEAL compares closely
    higher = &scratch;
}

extern "C" FheCiphertext fhe_add(FheContext handle, FheCiphertext aHandle, FheCiphertext bHandle) {
    try {
        auto* ctx = static_cast<BlindBeanContext*>(handle);
        const auto* a = static_cast<const seal::Ciphertext*>(aHandle);
        const auto* b = static_cast<const seal::Ciphertext*>(bHandle);
        if (!ctx || !a || !b) return nullptr;

        seal::Ciphertext scratch;
        ckks_align(*ctx, a, b, scratch);

        // Owned until returned: SEAL reports by throwing, and a raw pointer leaked on every refusal.
        auto result = std::make_unique<seal::Ciphertext>();
        ctx->evaluator->add(*a, *b, *result);
        return static_cast<FheCiphertext>(result.release());
    } catch (const std::exception& e) {
        fprintf(stderr, "[SEAL] fhe_add error: %s\n", e.what());
        return nullptr;
    }
}

extern "C" FheCiphertext fhe_subtract(FheContext handle, FheCiphertext aHandle, FheCiphertext bHandle) {
    try {
        auto* ctx = static_cast<BlindBeanContext*>(handle);
        const auto* a = static_cast<const seal::Ciphertext*>(aHandle);
        const auto* b = static_cast<const seal::Ciphertext*>(bHandle);
        if (!ctx || !a || !b) return nullptr;

        seal::Ciphertext scratch;
        ckks_align(*ctx, a, b, scratch);

        // Owned until returned: SEAL reports by throwing, and a raw pointer leaked on every refusal.
        auto result = std::make_unique<seal::Ciphertext>();
        ctx->evaluator->sub(*a, *b, *result);
        return static_cast<FheCiphertext>(result.release());
    } catch (const std::exception& e) {
        fprintf(stderr, "[SEAL] fhe_subtract error: %s\n", e.what());
        return nullptr;
    }
}

extern "C" FheCiphertext fhe_multiply(FheContext handle, FheCiphertext aHandle, FheCiphertext bHandle) {
    try {
        auto* ctx = static_cast<BlindBeanContext*>(handle);
        const auto* a = static_cast<const seal::Ciphertext*>(aHandle);
        const auto* b = static_cast<const seal::Ciphertext*>(bHandle);
        if (!ctx || !a || !b) return nullptr;

        seal::Ciphertext scratch;
        ckks_align(*ctx, a, b, scratch);
        // SEAL refuses only when the scale outgrows the modulus. At a small scale it does not, and
        // the rescale would then spend a base prime, which is the room the result needs.
        if (ctx->isCkks && ckks_level(*ctx, *a) < kCkksBasePrimes) {
            throw std::logic_error("no CKKS level left to multiply at");
        }

        // Owned until returned: SEAL reports by throwing, and a raw pointer leaked on every refusal.
        auto result = std::make_unique<seal::Ciphertext>();
        ctx->evaluator->multiply(*a, *b, *result);
        // Auto-relinearize to keep ciphertext size manageable
        ctx->evaluator->relinearize_inplace(*result, ctx->relinKeys);
        return static_cast<FheCiphertext>(result.release());
    } catch (const std::exception& e) {
        fprintf(stderr, "[SEAL] fhe_multiply error: %s\n", e.what());
        return nullptr;
    }
}

extern "C" void fhe_relinearize(FheContext handle, FheCiphertext ctHandle) {
    try {
        auto* ctx = static_cast<BlindBeanContext*>(handle);
        auto* ct  = static_cast<seal::Ciphertext*>(ctHandle);
        if (!ctx || !ct) return;
        ctx->evaluator->relinearize_inplace(*ct, ctx->relinKeys);
    } catch (const std::exception& e) {
        fprintf(stderr, "[SEAL] fhe_relinearize error: %s\n", e.what());
    }
}

extern "C" void fhe_rescale(FheContext handle, FheCiphertext ctHandle) {
    try {
        auto* ctx = static_cast<BlindBeanContext*>(handle);
        auto* ct  = static_cast<seal::Ciphertext*>(ctHandle);
        if (!ctx || !ct || !ctx->isCkks) return;
        ctx->evaluator->rescale_to_next_inplace(*ct);
    } catch (const std::exception& e) {
        fprintf(stderr, "[SEAL] fhe_rescale error: %s\n", e.what());
    }
}

// ============================================================
// Diagnostics
// ============================================================

extern "C" int32_t fhe_noise_budget(FheContext handle, FheCiphertext ctHandle) {
    try {
        auto* ctx = static_cast<BlindBeanContext*>(handle);
        auto* ct  = static_cast<seal::Ciphertext*>(ctHandle);
        if (!ctx || !ct) return 0;

        // Noise budget is meaningful for BFV/BGV, not for CKKS
        if (ctx->isCkks) return -1;

        return static_cast<int32_t>(ctx->decryptor->invariant_noise_budget(*ct));
    } catch (const std::exception& e) {
        fprintf(stderr, "[SEAL] fhe_noise_budget error: %s\n", e.what());
        return 0;
    }
}

// ============================================================
// Serialization
// ============================================================

extern "C" int32_t fhe_serialize_ciphertext(FheContext handle, FheCiphertext ctHandle,
                                             uint8_t* out_buf, size_t* out_len) {
    try {
        auto* ctx = static_cast<BlindBeanContext*>(handle);
        auto* ct  = static_cast<seal::Ciphertext*>(ctHandle);
        if (!ctx || !ct || !out_len) return -1;

        // ctx is null-checked only. Java calls this without the context's lock, so reading ctx here
        // would race fhe_destroy_context; move the Java call under nativeLock first.

        // Serialize to a stringstream first to measure size
        std::ostringstream oss(std::ios::binary);
        ct->save(oss);
        std::string data = oss.str();

        if (!out_buf || *out_len < data.size()) {
            *out_len = data.size();
            return -1; // buffer too small — caller can retry with correct size
        }

        std::memcpy(out_buf, data.data(), data.size());
        *out_len = data.size();
        return 0;
    } catch (const std::exception& e) {
        fprintf(stderr, "[SEAL] fhe_serialize_ciphertext error: %s\n", e.what());
        return -1;
    }
}

extern "C" FheCiphertext fhe_deserialize_ciphertext(FheContext handle,
                                                      const uint8_t* buf, size_t len) {
    try {
        auto* ctx = static_cast<BlindBeanContext*>(handle);
        if (!ctx || !buf || len == 0) return nullptr;

        std::string data(reinterpret_cast<const char*>(buf), len);
        std::istringstream iss(data, std::ios::binary);

        // Owned until loaded: load() throws on any malformed or foreign ciphertext.
        auto ct = std::make_unique<seal::Ciphertext>();
        ct->load(*ctx->sealCtx, iss);
        return static_cast<FheCiphertext>(ct.release());
    } catch (const std::exception& e) {
        fprintf(stderr, "[SEAL] fhe_deserialize_ciphertext error: %s\n", e.what());
        return nullptr;
    }
}

// ============================================================
// Memory Management
// ============================================================

extern "C" void fhe_free_ciphertext(FheCiphertext ctHandle) {
    if (ctHandle) {
        auto* ct = static_cast<seal::Ciphertext*>(ctHandle);
        delete ct;
    }
}

// ============================================================
// Key Management
// ============================================================

extern "C" int32_t fhe_export_keys(FheContext handle, uint8_t* out_buf, size_t* out_len) {
    try {
        auto* ctx = static_cast<BlindBeanContext*>(handle);
        if (!ctx || !out_len) return -1;

        std::ostringstream oss(std::ios::binary);
        ctx->secretKey.save(oss);
        ctx->publicKey.save(oss);
        ctx->relinKeys.save(oss);

        std::string data = oss.str();
        if (!out_buf || *out_len < data.size()) {
            *out_len = data.size();
            return -1; // buffer too small
        }

        std::memcpy(out_buf, data.data(), data.size());
        *out_len = data.size();
        return 0;
    } catch (const std::exception& e) {
        fprintf(stderr, "[SEAL] fhe_export_keys error: %s\n", e.what());
        return -1;
    }
}

extern "C" int32_t fhe_import_keys(FheContext handle, const uint8_t* buf, size_t len) {
    try {
        auto* ctx = static_cast<BlindBeanContext*>(handle);
        if (!ctx || !buf || len == 0) return -1;

        std::string data(reinterpret_cast<const char*>(buf), len);
        std::istringstream iss(data, std::ios::binary);

        // Load into temporaries and commit only once every key has loaded. Loading straight into
        // ctx left a payload that broke after the secret key with another generation's secret
        // key beside this context's public key, and the next export wrote that pair to disk.
        seal::SecretKey secretKey;
        seal::PublicKey publicKey;
        seal::RelinKeys relinKeys;
        secretKey.load(*ctx->sealCtx, iss);
        publicKey.load(*ctx->sealCtx, iss);
        relinKeys.load(*ctx->sealCtx, iss);

        auto encryptor = std::make_unique<seal::Encryptor>(*ctx->sealCtx, publicKey);
        auto decryptor = std::make_unique<seal::Decryptor>(*ctx->sealCtx, secretKey);

        ctx->secretKey = std::move(secretKey);
        ctx->publicKey = std::move(publicKey);
        ctx->relinKeys = std::move(relinKeys);
        ctx->encryptor = std::move(encryptor);
        ctx->decryptor = std::move(decryptor);

        return 0;
    } catch (const std::exception& e) {
        fprintf(stderr, "[SEAL] fhe_import_keys error: %s\n", e.what());
        return -1;
    }
}

// ── CKKS batching ────────────────────────────────────────────────────────────
// CKKS is a vector scheme. Encrypting one double at a time leaves every slot but
// the first empty, which is why a CKKS rotation had to go through the scalar path
// and could only carry slot 0.

extern "C" FheCiphertext fhe_encrypt_double_array(FheContext handle, const double* values, size_t count) {
    try {
        auto* ctx = static_cast<BlindBeanContext*>(handle);
        if (!ctx || !ctx->isCkks || !values || count == 0) return nullptr;

        seal::CKKSEncoder encoder(*ctx->sealCtx);
        size_t slot_count = encoder.slot_count();   // degree/2 for CKKS
        if (count > slot_count) {
            fprintf(stderr, "[SEAL] batch exceeds max slot count (%zu > %zu)\n", count, slot_count);
            return nullptr;
        }

        std::vector<double> pod(values, values + count);
        pod.resize(slot_count, 0.0);

        seal::Plaintext plain;
        encoder.encode(pod, ctx->scale, plain);

        auto* ct = new seal::Ciphertext();
        ctx->encryptor->encrypt(plain, *ct);
        return static_cast<FheCiphertext>(ct);
    } catch (const std::exception& e) {
        fprintf(stderr, "[SEAL] fhe_encrypt_double_array error: %s\n", e.what());
        return nullptr;
    }
}

extern "C" int32_t fhe_decrypt_double_array(FheContext handle, FheCiphertext ctHandle,
                                            double* out_values, size_t max_count) {
    try {
        auto* ctx = static_cast<BlindBeanContext*>(handle);
        auto* ct  = static_cast<seal::Ciphertext*>(ctHandle);
        if (!ctx || !ct || !ctx->isCkks || !out_values) return 0;

        seal::Plaintext plain;
        ctx->decryptor->decrypt(*ct, plain);

        seal::CKKSEncoder encoder(*ctx->sealCtx);
        std::vector<double> result;
        encoder.decode(plain, result);

        size_t copy_count = std::min(result.size(), max_count);
        std::memcpy(out_values, result.data(), copy_count * sizeof(double));
        return static_cast<int32_t>(copy_count);
    } catch (const std::exception& e) {
        fprintf(stderr, "[SEAL] fhe_decrypt_double_array error: %s\n", e.what());
        return 0;
    }
}

// ── Parameter introspection ──────────────────────────────────────────────────
// t bounds every BFV slot. SEAL's BatchEncoder reduces an out-of-range value mod t
// without complaint, so Java must know t to refuse the input instead.

extern "C" uint64_t fhe_plain_modulus(FheContext handle) {
    try {
        auto* ctx = static_cast<BlindBeanContext*>(handle);
        if (!ctx || ctx->isCkks) return 0;   // CKKS has no plaintext modulus
        return ctx->sealCtx->first_context_data()->parms().plain_modulus().value();
    } catch (const std::exception& e) {
        fprintf(stderr, "[SEAL] fhe_plain_modulus error: %s\n", e.what());
        return 0;
    }
}

extern "C" uint64_t fhe_slot_count(FheContext handle) {
    try {
        auto* ctx = static_cast<BlindBeanContext*>(handle);
        if (!ctx) return 0;
        if (ctx->isCkks) {
            seal::CKKSEncoder encoder(*ctx->sealCtx);
            return static_cast<uint64_t>(encoder.slot_count());
        }
        seal::BatchEncoder encoder(*ctx->sealCtx);
        return static_cast<uint64_t>(encoder.slot_count());
    } catch (const std::exception& e) {
        fprintf(stderr, "[SEAL] fhe_slot_count error: %s\n", e.what());
        return 0;
    }
}
