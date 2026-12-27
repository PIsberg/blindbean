# Security Model & Limitations

What BlindBean's schemes give you, what they deliberately do not, and the
operational rules that keep encrypted math correct. Read this before putting
encrypted fields in production.

## What each scheme provides

| | Paillier | BFV | CKKS |
|---|---|---|---|
| Data | Arbitrary-precision integers | Exact integers within about ±516,000, single or batched | Approximate reals |
| Add / Subtract (ciphertext ⊕ ciphertext) | ✅ | ✅ | ✅ |
| Multiply (ciphertext ⊗ ciphertext) | ❌ (partially homomorphic) | ✅ | ✅ |
| Exactness | Exact | Exact | **Approximate** — expect small floating error (scale-dependent) |
| Backend | Pure Java (+ Vector API acceleration) | Microsoft SEAL (native) | Microsoft SEAL (native) |
| Security target | Key-size dependent | 128-bit (HomomorphicEncryption.org standard params) | 128-bit (same) |

## What no scheme here provides

- **Comparisons and branching on encrypted data.** There is no `<`, `==`,
  `min`, or conditional logic over ciphertexts. If your workflow needs
  "is the encrypted balance below X?", that decision must happen after
  decryption by a key holder, or be redesigned.
- **Integrity or authenticity.** These schemes are malleable *by design* —
  that is what makes the math work. Anyone who can write to a stored
  ciphertext can meaningfully alter the plaintext it decrypts to (e.g. add a
  known value). Protect stored ciphertexts with ordinary integrity controls
  (signatures/MACs at the record level, database permissions, audit).
- **Protection from the key holder.** This is confidentiality *in use*
  against parties who compute on the data — not against whoever holds the
  private key.
- **String/boolean math.** Encrypted storage of `String`/`boolean` is
  supported, but the processor deliberately generates no `add*`/`multiply*`
  for them; arithmetic on encoded text would corrupt it silently.
- **Constant-time execution / timing-side-channel resistance.** The pure-Java
  Paillier path relies on `BigInteger.modPow`, which is *not* constant-time on
  the JVM — encryption and, especially, decryption timings can vary with the
  secret exponent. The threat model here is confidentiality of data *in use*,
  **not** an adversary who can measure fine-grained timing of a key holder's
  decrypt calls. If that is in scope, isolate the key-holding process and do
  not expose its per-operation latency (and note SEAL's BFV/CKKS are likewise
  not hardened against local micro-architectural side channels).
  `-Dblindbean.paillier.crt=true` makes this weaker in exchange for decrypts
  that are about 3.6x faster: it computes modulo the secret primes, so someone
  who can both choose ciphertexts and time their decryption can work towards the
  key itself. It is off by default. Leave it off in any service that decrypts on
  request; `load-tests/results/0.2.0/paillier-decrypt-crt.md` has the details.

## Operational rules

### Noise budget (BFV/CKKS)

Every native ciphertext carries a finite noise budget; each operation —
especially multiplication — spends some. When it hits zero the plaintext is
gone, and BFV decryption is refused with an `FheException` (details under
"Noise budget" below). `FheContext.noiseBudget(ct)` exposes the
remaining budget (also surfaced as the `fhe.noise_budget` metric); check it
in long computation chains and re-encrypt (bootstrap-by-decrypt at a trusted
point) before it runs out. With the default `polyModulusDegree = 8192`,
budget comfortably covers additive workloads and shallow multiplication
depth; deep circuits need explicit budget management.

### CKKS approximation

CKKS is approximate by construction: `3.14 + 3.14` decrypts to *≈* `6.28`.
The `scale` parameter (default 2^40 in the examples) trades precision
against budget. Never use CKKS for values that must round-trip exactly
(money belongs in Paillier: `BigDecimal`, or integer cents as a `long`. Not in
BFV, whose slots end at about ±516,000, which is 5,160.00 in cents).

### Parameters are security floors

The shipped parameters target 128-bit security. Do not lower
`polyModulusDegree` below 8192 or weaken the coefficient modulus to gain
speed — that silently downgrades the security level of every ciphertext
produced under the context.

### Key management

- `BlindContext.exportKeys(path)` / `loadKeys(path)` serialize the full key
  bundle **including private key material**. Treat the file like a private
  key: filesystem permissions, encrypted volumes, never in VCS, never in
  logs.
- `exportKeys` never loses the previous bundle, and never replaces the file that holds it. The
  bundle is serialized in memory first, so one that cannot be serialized touches nothing. An
  existing file is then rewritten in place, through any symbolic link, so it keeps its owner,
  group, mode, ACL and hard links, and a symlinked key path stays a link. While it is rewritten,
  its previous bytes sit in `.<name>.bak` beside it, created owner-only on POSIX (a copied mode
  would apply to the exporting user's group) and with the original's ACL on Windows, and an I/O
  error during the write puts them back. If the process is killed mid-write, that backup survives
  and every later export refuses, naming it, until you restore it over the key file or remove it:
  it may be the only intact copy. A key file the process cannot write fails before anything
  changes, and so does one whose directory is not writable, since the backup goes there. A key
  file that does not exist yet is created owner-only on POSIX, whatever the umask. (#258 renamed a temporary file over the destination instead, which replaced symlinks
  and reset shared permissions to owner-only.)
- `loadKeys` treats the file as untrusted input. Whatever its bytes, it
  restores a bundle or throws `FheException`: class names outside the
  bundle's own classes are refused before they are loaded, the allowlist
  filter rejects everything else before instantiation, and no array may
  claim more bytes than the file holds. Jazzer fuzzes it on every change
  (`KeyBundleLoadFuzzTest`). The path itself is the caller's choice:
  sanitize it if any part of it is user-derived.
- Rotation is re-encryption: there is no in-place re-key. Use
  `BlindRotation`, which holds the old and new key generations side by side
  so plaintext exists only inside `rotate()` and the thread's context is not
  swapped until you `commit()`:

  ```java
  PaillierKeyPair next = new PaillierKeyPair(2048);
  try (BlindRotation rotation = BlindRotation.fromCurrent(next)) {
      for (Wallet w : repository.findAll()) {
          new WalletBlindWrapper(w).rotateBalance(rotation);  // generated hook
          repository.save(w);
      }
      rotation.commit();                 // new keys become this thread's context
      BlindContext.exportKeys("keys.bin");
  }
  ```

  BFV and CKKS rotate the same way, through a second native context holding
  fresh SEAL keys — `BlindRotation.fromCurrentFhe()` derives it from the
  installed context's scheme and parameters, or pass two contexts explicitly
  with `BlindRotation.fhe(source, target)`. A BFV ciphertext carries every
  batch slot, so single values and batches rotate identically, and a rotated
  ciphertext remains a first-class operand under the new keys.

  Rotation is **not** atomic across your datastore: persisting each rotated
  value is yours to do, and a crash midway leaves some rows under the old
  keys and some under the new. Keep the old bundle until the batch has been
  verified, and retire it only afterwards. An abandoned (uncommitted)
  session leaves the installed context untouched and frees any context it
  created, so a failed batch cannot strand you without working keys.
  `commit()` is terminal: it installs the new keys, closes the retired
  native context, and refuses further rotation under the old keys.

  **Re-running an interrupted batch is safe.** Rows that already moved are
  refused with a `WrongKeyException` instead of being rotated a second time —
  catch it and skip them:

  ```java
  for (Wallet w : repository.findAll()) {
      try {
          new WalletBlindWrapper(w).rotateBalance(rotation);
          repository.save(w);
      } catch (WrongKeyException alreadyRotated) {
          // this row moved before the crash — leave it alone
      }
  }
  ```

### Ciphertexts are bound to their key generation

Every ciphertext carries a 16-byte stamp identifying the keys that produced
it (`KeyTag`), and decryption, homomorphic operations and rotation all refuse
one that belongs to a different generation.

This is not belt-and-braces: **neither scheme fails on a foreign ciphertext.**
Paillier decryption under the wrong key is well-defined — by the Carmichael
property `c^λ ≡ 1 (mod n)` for any `c` coprime to `n`, so `L()` divides
exactly and you get a plausible wrong number back. SEAL is no better: two
contexts built from the same parameters share a `parms_id`, so a ciphertext
from one deserializes cleanly into the other and decrypts to noise. Without
the stamp, rotating an already-rotated value replaced real data with
well-formed garbage, undetectably, and unrecoverably once the old key was
retired.

The stamp is a truncated SHA-256 over key material with domain separation —
for Paillier the *public* modulus, for BFV/CKKS the serialized SEAL key blob.
It is derived, not randomly assigned, so it survives an
`exportKeys`/`loadKeys` round trip; a random id would be regenerated on
restart and the context would then repudiate its own ciphertexts.

Ciphertexts written before stamping existed carry no header. They are read as
**legacy** and still decrypt — refusing them would make existing data
unreadable — so a dataset heals as it is rewritten, but an un-rewritten legacy
row does not yet have this protection.

### The BFV plaintext modulus bounds every slot

BFV slots are values mod `t`, the plaintext modulus. The default parameters ask
`PlainModulus::Batching(degree, 20)` for a **20-bit** `t` (1,032,193), so a slot
carries roughly **±516,000** — a `long[]` field is really a 20-bit int array.

This used to fail silently and destructively. SEAL's `BatchEncoder` reduces an
out-of-range value mod `t` without complaint, so 1,000,000 decrypted as -32,193,
and a *single* out-of-range entry corrupted **every other slot in the vector**.
`FheContext.encryptLongArray` now rejects such values with an `FheException`
naming the offending slot; `maxSlotValue()` reports the limit. If you need wider
values, raise the plaintext modulus (at the cost of noise budget) or decompose
across ciphertexts.

The guard covers what you encrypt, not what you compute. A homomorphic sum or
product is taken mod `t` under encryption, so 400,000 + 400,000 decrypts as
-232,193, and the result is an ordinary slot value that nothing can recognise as
wrapped. Size the inputs so that the largest *result* stays within
`maxSlotValue()`.

### Paillier is signed only through `decryptSigned`

Paillier's plaintext space is Z_n. A raw `decrypt` therefore returns a residue in
[0, n): `encrypt(-5)` comes back as `n - 5`, a several-hundred-digit positive
integer. The generated wrappers decode every *numeric* field through
`PaillierMath.decryptSigned`, which applies the balanced representation (residues
above n/2 are negative) — the convention the additive homomorphism already obeys,
so `encrypt(-5) + 7` still decrypts as 2.

Strings and `byte[]` are encoded as **unsigned magnitudes** and must keep using
plain `decrypt`; reading them signed would turn any blob whose leading bit is set
into a negative number.

### The Paillier modulus bounds every plaintext

`PaillierMath.encrypt` accepts only the balanced range `[-(n-1)/2, (n-1)/2]` and
throws `IllegalArgumentException` for anything wider. It used to reduce a wider
value mod n without complaint, so it decrypted to a plausible wrong number. A
`String` or `byte[]` field hit this first: its bytes become one integer, so at
the 2048-bit default anything past **255 bytes** (63 at 512 bits) came back as
unrelated bytes. The upper half of [0, n) is refused too, because every signed
decode and every key rotation reads it as negative. Split longer values across
fields, or use a larger modulus. A rotation onto a smaller target modulus refuses
a value the target cannot hold in the same way.

### An empty column is not an encrypted zero

A Paillier ciphertext is a nonzero value below n² that shares no factor with n, and anything else is
refused with an `IllegalArgumentException`. The case that matters is the empty string, which is what
a `NOT NULL DEFAULT ''` column holds before its first write. It parses as 0, and 0 used to pass
through every formula: it decrypted to a plausible balance of 0, and adding to it multiplied by 0,
so the deposit was lost and a correctly stamped ciphertext of 0 was stored in its place. Use null
for "no value".

This is a sanity check, not integrity protection. Any other value in the range still decrypts to
something, which is why the "Integrity or authenticity" point above stands.

### Exact decimals

CKKS is approximate and must never hold money. Use `BigDecimal` on Paillier: it is
stored as the unscaled integer at a fixed `scale`, so `19.99 + 0.01` is exactly
`20.00`. The scale is part of the storage format — changing it makes every value
already written decode at the wrong magnitude — and a value with more decimals
than the scale is rejected rather than rounded.

### Noise budget: you get four multiplies

Every homomorphic operation spends noise budget. At zero the ciphertext is
garbage: SEAL returns a plausible **wrong number** rather than failing. BlindBean
therefore **refuses to decrypt it** (`FheException`) instead of handing the answer
back — the same stance it takes on a foreign ciphertext and an out-of-range BFV
slot. Escape hatch, for studying the corruption only:
`-Dblindbean.noise.guard=false`.

CKKS has no noise budget (the native call returns -1) — its failure mode is
precision decay, not a cliff, and it cannot be detected this way.

Measured at the default BFV parameters (`load-tests`, see `results/0.1.0/`):

| Depth | Noise budget | Correct? |
|:------|:-------------|:---------|
| 0 (encrypt) | 146 bits | yes |
| 4 multiplies | 19 bits | yes |
| **5 multiplies** | **0 bits** | **REFUSED** (before the guard: returned 49,663, expected 64) |

So BFV survives **four chained multiplications** at these parameters. Additions
are nearly free; multiplies are what spend the budget. Watch
`FheContext.noiseBudget()` as you chain operations: the guard tells you that you
*ran out*, not that you are *about to*. To buy more depth, raise the polynomial
modulus degree, or restructure to use fewer multiplies.

CKKS holds roughly 8-9 correct decimal digits over 1,000 chained additions. Fine
for signals and ML features; never acceptable for money.

### CKKS depth: you get two multiplies, and a range after the last one

Each CKKS multiply drops its result one level down the modulus chain. Degree 8192
and scale 2^40 give it two levels; a third chained multiply is refused with an
`FheException` that says so. Degree 16384 gives seven, for larger ciphertexts
(1.7 MB) and slower operations. `(a*b)*(c*d)` is four factors at depth two, so
pairing factors goes further than multiplying them one after another.

Operands may sit at different depths: `a*b + c` and `a*b * c` bring the fresher
operand to the other's level and scale first. Until `CkksDepthTest` they failed
with "fhe_add returned NULL", which left the generated `addX(double)` unusable
after any `mulX`.

After the last multiply a single encrypted `double` must stay within about
±1.37e11 (2^37). Past that it wraps, and **nothing detects it**: 2e11 decrypts as
about -7.5e10. The range is the same at every scale and degree. While a level is
left it is far larger (2^77 after one of two multiplies). If results can get
there, scale the inputs down, or decrypt and re-encrypt before the last multiply.

The scale must be between 2^30 and 2^60. The modulus chain is derived from it;
`load-tests/results/0.2.0/ckks-modulus-chain.md` explains how and what it costs.

### Ciphertext expansion

A BFV ciphertext is sized by the parameters, not the payload: a single `long`
costs the same ~432 KB as a full 8,192-slot vector — an expansion of **54,000x**
for one value, versus **7x** when the slots are filled. Paillier-2048 is 67x.
Batching is not an optimisation; it is how you stop paying for empty slots.

### Paillier key size

`PaillierKeyPair(bits)` sizes the **modulus** `n`, splitting `bits` across the
two primes. Paillier's hardness is factoring `n`, so size it like an RSA
modulus: **2048 is the minimum** (`BlindContext.DEFAULT_PAILLIER_BITS`), and
3072 is what backs a 128-bit-equivalent claim. The 1024-bit default this
library previously shipped is ~80-bit security, which NIST disallowed after
2013.

Note the "128-bit security" figure quoted for the BFV/CKKS parameters is a
statement about **those** parameters (per the HomomorphicEncryption.org
standard) and says nothing about your Paillier modulus, which you size
yourself.
- Ciphertexts cannot move between parameter sets. Rotation requires the
  source and target contexts to share a scheme and `polyModulusDegree`;
  mismatches are rejected up front.
- Ciphertexts are bound to the keys and (for BFV/CKKS) the context
  parameters that produced them; a ciphertext from one context cannot be
  operated on under another.

### Paillier encryption is randomised

Every Paillier encryption draws a fresh blinding factor `r` from `SecureRandom`,
rejection-sampled to a unit in `Z_n*` (coprime to `n`). This is what makes the
scheme semantically secure (IND-CPA): encrypting the same value twice yields
different ciphertexts that both decrypt to it. The randomness is neither
optional nor configurable — a deterministic encryption here would be a break.

### Native library loading

Loading `blindbean_fhe` runs its code inside the JVM with the application's privileges, so where
it comes from is a trust decision. BlindBean loads it from the directory in
`blindbean.native.path`, or, with that property unset, from the first absolute
`java.library.path` entry holding it. It never searches the working directory and skips relative
`java.library.path` entries such as the `.` in the JDK's Windows default (CWE-427, #254). A set
property that does not hold the library is an error, not a reason to look elsewhere.

In production, set `blindbean.native.path` to an absolute directory that only the deployment can
write. What BlindBean cannot control: the operating system's own loader resolves the library's
dependencies by its rules, and anyone who can write the configured directory or a
`java.library.path` entry can still replace the library.

### Threading

`BlindContext` state is thread-local; use `snapshot()`/`restore()` to move
it across virtual-thread boundaries, and prefer the provided async paths for
concurrent FHE work. Native contexts are internally synchronized but a
single context serializes its native calls — for throughput, use one context
per worker rather than sharing one across many threads.

Initialise the context on the calling thread before starting async work.
`BlindContext.getPaillier()` generates a key pair when a platform thread has
none, and logs a WARNING, because only that thread holds the key. On a virtual
thread, where `BlindAsync` runs every task, it throws `IllegalStateException`:
the key would be discarded with the task, and before this check an async encrypt
without a context completed normally and stored a ciphertext nobody could read.
`BlindRotation.fromCurrent(target)` likewise refuses a thread with no context
rather than inventing a source key.

Closing a context (`FheContext.close()`, `BlindContext.clear()`) while other
threads still use it is safe: each of their calls either completes or throws
`FheException` ("FheContext has been closed"). Reading a stored ciphertext back
was the exception until `FheCiphertextSerializationRaceTest`: it called SEAL
without the context's lock, and a concurrent close crashed the JVM.

## Reporting

Security reports: use GitHub private vulnerability reporting on this
repository rather than public issues.
