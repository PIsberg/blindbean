---
name: blindbean
description: Use BlindBean to compute on encrypted data in Java — annotate a field @Homomorphic, operate through the generated wrapper, manage and rotate keys. Covers scheme choice (Paillier / BFV / CKKS), the generated API, key export/rotation, async, and the JUnit extension. Use when adding or changing encrypted fields, choosing a scheme, wiring BlindContext, rotating keys, or debugging FheException / WrongKeyException / "no native library" failures.
---

# BlindBean

Homomorphic encryption behind annotations. You mark a field `@Homomorphic`, and a compile-time
annotation processor generates a `<Entity>BlindWrapper` that encrypts, decrypts, and does maths on
the value **without ever putting the plaintext in the entity**.

```xml
<dependency>
    <groupId>se.deversity</groupId>
    <artifactId>blindbean</artifactId>
    <version>0.1.0</version>
</dependency>
```

Every JVM running BlindBean needs these, including your test runner:

```
--add-modules jdk.incubator.vector --enable-native-access=ALL-UNNAMED
```

Paillier is pure Java and works out of the box. **BFV and CKKS need the native SEAL library**
(`blindbean_fhe.dll/.so/.dylib`) from the release assets, located with
`-Dblindbean.native.path=<absolute dir>` (only that directory is searched; unset, only absolute
`java.library.path` entries; never the working directory). Without it, any BFV/CKKS call throws `FheException` — the message
tells you what it looked for and where.

---

## 1. Pick the scheme first

The scheme is not a preference; it is decided by the field's type and by what you need to compute.
The processor enforces the pairing and fails the build if you get it wrong.

| Field holds | Scheme | Add / sub | Can multiply | Notes |
|---|---|---|---|---|
| `long`, `int`, `short`, `byte`, `BigInteger` | `PAILLIER` | ✅ | ❌ | Pure Java, no native lib. The default. |
| `BigDecimal` | `PAILLIER` | ✅ | ❌ | **Exact** decimals at a fixed `scale`. Use this for money. |
| `String` | `PAILLIER` | ❌ | ❌ | Encoded, not arithmetic. **Must** be Paillier. At most 255 UTF-8 bytes at the 2048-bit default; longer is refused, and so is a leading U+0000 (it would be dropped). |
| `byte[]` | `PAILLIER` | ❌ | ❌ | Opaque blob. No arithmetic on bytes. Same 255-byte cap. |
| `boolean` | `PAILLIER` | ❌ | ❌ | Maths is meaningless, so none is generated. |
| `Instant`, `LocalDate` | `PAILLIER` | ❌ | ❌ | *Points* in time — "Tuesday + Thursday" is nonsense. |
| `Duration` | `PAILLIER` | ✅ | ❌ | A *quantity*, so it adds. |
| `float`, `double` | `CKKS` | ✅ | ✅ | **Approximate** — see §7. Needs native. |
| `float[]`, `double[]` | `CKKS` | ✅ | ✅ | Vectors, slot-wise. This is what CKKS is *for*. Needs native. |
| `long[]`, `int[]`, `short[]` | `BFV` | ✅ | ✅ | SIMD batching, thousands of slots at once. **Mind the slot range** — see §7. Needs native. |

**Null.** The reference types (`BigDecimal`, `byte[]`, `String`, `java.time`, the arrays) accept null on both sides: `encryptX(null)` writes null, and a null column decrypts to null. Boxed scalars (`Long`, `Double`, …) take the *primitive* on the way in, so they are nullable **outbound only** — a null column decrypts to null; to store a null, set the entity's field to null yourself. **An empty string is not null**: a Paillier column holding `""` (a `NOT NULL DEFAULT ''` column) is refused with an `IllegalArgumentException`, it does not read as 0.

**Money goes in `BigDecimal` on Paillier, never CKKS.** CKKS is approximate; `19.99 + 0.01` may not be exactly `20.00`. Paillier stores the unscaled integer at a fixed `scale`, so it is exact:

```java
@Homomorphic(scheme = Scheme.PAILLIER, type = java.math.BigDecimal.class, scale = 2)
private String price;      // 19.99 is stored as the integer 1999
```

`scale` is part of the storage format — change it and everything already written decodes at the wrong magnitude. A value with more decimals than the scale is **rejected**, not rounded: silently losing a cent is worse than failing.

**Paillier cannot multiply.** It is additively homomorphic; `BlindMath.multiply` on a Paillier
ciphertext throws `UnsupportedOperationException`. If you need products, the field must be BFV or
CKKS, which means it needs the native library.

There are **no encrypted comparisons** in any scheme. You cannot ask "is the balance > 100" without
decrypting. Design around this before you build on it.

---

## 2. Declare the entity

The encrypted value lives in the entity as a **hex `String`** — that is the storage type, whatever
the logical type is. `type()` tells the processor what the plaintext really is.

```java
import se.deversity.blindbean.annotations.BlindEntity;
import se.deversity.blindbean.annotations.Homomorphic;
import se.deversity.blindbean.annotations.Scheme;

@BlindEntity
public class UserAccount {

    @Homomorphic(scheme = Scheme.PAILLIER, type = long.class)
    private String balance;            // hex ciphertext, NOT a long

    @Homomorphic(scheme = Scheme.CKKS, type = double.class)
    private String riskScore;

    @Homomorphic(scheme = Scheme.BFV, type = long[].class)
    private String readings;           // a whole vector in one ciphertext

    public String getBalance() { return balance; }
    public void setBalance(String balance) { this.balance = balance; }
    // ... getters and setters for the others
}
```

Rules the processor enforces at compile time — all of these are build errors, not runtime surprises:

- the class must not be abstract, and needs a no-arg constructor;
- **the field must be declared `String`** (it holds hex, not the plaintext);
- a public getter *and* setter must exist for each annotated field;
- `String` fields require `PAILLIER`; `float`/`double` require `CKKS`; `long[]` requires `BFV`.

Proxies are **source-generated, not reflective** — no runtime magic, no bytecode weaving. The
wrapper is real code you can read in `target/generated-sources`.

---

## 3. Boot a context, then use the wrapper

`BlindContext` is **thread-local**. Each thread that touches encrypted data needs its own context,
and must `clear()` it afterwards or it leaks the native handle.

```java
BlindContext.init();                       // Paillier, 2048-bit modulus
BlindContext.initBfv(8192);                // BFV   (needs native)
BlindContext.initCkks(8192, Math.pow(2, 40));  // CKKS (needs native)
try {
    ...
} finally {
    BlindContext.clear();                  // idempotent; always do this
}
```

The generated wrapper is named `<Entity>BlindWrapper` and its methods are suffixed with the
capitalised field name:

```java
UserAccount account = new UserAccount();
var w = new UserAccountBlindWrapper(account);

w.encryptBalance(1000L);                   // plaintext in, hex ciphertext into the entity
w.addBalance(500L);                        // add a plaintext — no need to encrypt it yourself
w.addBalance(someCiphertext);              // ...or another ciphertext
long total = w.decryptBalance();           // 1500

Ciphertext ct = w.getCiphertextBalance();  // the raw value, e.g. to persist or rotate
```

Per field `X` you get `encryptX`, `decryptX`, `getCiphertextX`, `rotateX`, and — only where the
algebra allows it — `addX`, `subX`, `mulX`. The maths methods are **overloaded**: one taking a
`Ciphertext`, one taking the plaintext directly.

The signatures follow `type()`: a `long` field gives `encryptX(long)` / `long decryptX()`, a
`long[]` field gives `encryptX(long[])` / `long[] decryptX()`. **Omit `type()` and you get
`BigInteger`**, which is the default — so `@Homomorphic(scheme = Scheme.PAILLIER)` on its own
produces `encryptX(BigInteger)`, not `encryptX(long)`.

**String and boolean fields get no maths methods at all** — only `encrypt`/`decrypt`/
`getCiphertext`/`rotate` — because adding two encoded strings corrupts them.

`BlindMath.add / subtract / multiply` are the same operations on bare `Ciphertext`s, when you are
not going through an entity.

---

## 3b. Nested entities

An entity that owns another entity reaches into it with `@BlindNested`:

```java
@BlindEntity
public class Order {
    @Homomorphic(scheme = Scheme.PAILLIER, type = java.math.BigDecimal.class, scale = 2)
    private String total;

    @BlindNested
    private UserAccount customer;      // itself a @BlindEntity
    // ... getter + setter
}

var order = new OrderBlindWrapper(o);
order.customer().subBalance(new BigDecimal("19.99"));   // straight through, still encrypted
```

The generated `customer()` hands back the nested entity's **own wrapper**, so everything it supports
— encrypt, decrypt, arithmetic, rotation — is reachable, and each entity keeps its own scheme. It
writes through to the same object, not a copy. A null nested entity yields a **null wrapper** rather
than an NPE several frames deep.

It's deliberately explicit: the processor does not go hunting for `@BlindEntity`-typed fields on its
own. A field cannot be both `@Homomorphic` and `@BlindNested` — it is either an encrypted value or a
nested entity.

**Inherited fields work.** A `@Homomorphic` or `@BlindNested` field on a (possibly abstract,
unannotated) superclass is generated into the subclass entity's wrapper, through the inherited
accessors. Those accessors must be public, or non-private in the entity's own package; a
`protected` getter in a base class from another package is a compile error, as is redeclaring an
inherited field's name in the subclass.

**Records are not supported**, and won't be without a redesign: the wrapper stores each ciphertext by
calling `setX(...)` on the entity, and a record's components are final. Use a class with a getter and
setter per field. The processor says so rather than failing obscurely.

## 4. Keys are the whole game

Encrypted data is worthless without the key and unrecoverable if you lose it. `BlindContext.init()`
generates a **fresh key pair every call** — if you restart your app without persisting the keys,
every ciphertext you already wrote is permanently unreadable.

```java
BlindContext.exportKeys("keys.bin");   // do this once, keep the file safe
BlindContext.loadKeys("keys.bin");     // every subsequent boot
```

**Paillier key size:** `PaillierKeyPair(bits)` sizes the *modulus* `n`, splitting `bits` across the
two primes. It is an RSA-style modulus — **2048 is the minimum**
(`BlindContext.DEFAULT_PAILLIER_BITS`), 3072 for a 128-bit-equivalent claim. Do not copy the small
key sizes used in this repo's own tests; those are chosen for keygen speed.

The "128-bit security" figure quoted for BFV/CKKS describes *those parameters*. It says nothing
about your Paillier modulus, which you size yourself.

---

## 5. Rotating keys

There is no in-place re-key: rotation is decrypt-then-encrypt. `BlindRotation` holds both key
generations side by side so plaintext exists only inside `rotate()`, and the thread's context is not
swapped until `commit()`.

```java
PaillierKeyPair next = new PaillierKeyPair(2048);
try (BlindRotation rotation = BlindRotation.fromCurrent(next)) {
    for (UserAccount a : repository.findAll()) {
        try {
            new UserAccountBlindWrapper(a).rotateBalance(rotation);
            repository.save(a);
        } catch (WrongKeyException alreadyRotated) {
            // this row moved in an earlier, interrupted run — skip it
        }
    }
    rotation.commit();                 // new keys become this thread's context
    BlindContext.exportKeys("keys.bin");   // PERSIST THEM, or you just lost everything
}
```

BFV/CKKS rotate the same way via `BlindRotation.fromCurrentFhe()` (fresh SEAL keys, same
parameters), or `BlindRotation.fhe(source, target)` for two explicit contexts.

**Rotation is not atomic across your datastore.** Persisting each value is yours to do, and a crash
midway leaves some rows old and some new. Keep the old key bundle until the batch is verified.
Re-running the batch **is** safe: every ciphertext is stamped with the key generation that produced
it, so an already-rotated row raises `WrongKeyException` instead of being rotated twice — catch it
and skip, as above.

That stamp matters more than it looks. Neither Paillier nor SEAL *fails* on a foreign ciphertext —
they decrypt it to a plausible wrong value. Without the check, rotating a row twice would silently
replace real data with well-formed garbage.

`commit()` is terminal: rotating under the retired keys afterwards is refused.

---

## 6. Async and testing

Async is **opt-in**, behind the `blindbean.apt.async` processor flag (default off). With it on, every
wrapper method gains an `Async` twin:

```java
CompletableFuture<Void>       f1 = w.encryptBalanceAsync(BigInteger.valueOf(1000));
CompletableFuture<BigInteger> f2 = w.decryptBalanceAsync();

// or drive anything through the executor yourself:
CompletableFuture<Long> f3 = BlindAsync.supplyAsync(() -> w.decryptBalance());
```

`BlindContext` is thread-local, so a task running on another thread has **no context at all** unless
you carry one over. `BlindAsync` carries the caller's, so call `init()` or `loadKeys()` first; for
your own threads use `BlindContext.snapshot()` / `restore()`. A virtual thread without a context
throws `IllegalStateException`. A platform thread without one still generates a *fresh* Paillier key
and logs a WARNING: only that thread holds the key, so what it writes is unreadable once it ends.

In tests, prefer the JUnit extension over hand-rolled setup — it manages the whole lifecycle. It
lives in `se.deversity:blindbean-junit`, which the `blindbean` aggregate does **not** include (that
would put JUnit on every consumer's production classpath), so add it in test scope:

```java
@BlindBeanTest                                              // Paillier defaults
@BlindBeanTest(scheme = Scheme.BFV, polyModulusDegree = 8192)
@BlindBeanTest(scheme = Scheme.CKKS, polyModulusDegree = 8192, ckksScale = 1099511627776.0)
class MyTest { ... }
```

Nested classes inherit the enclosing annotation. So do subclasses of an annotated base class, and
a composed annotation that carries `@BlindBeanTest` works as well.

---

## 7. Things that will bite you

- **A BFV slot is not a `long`.** The plaintext modulus is ~20 bits, so a slot carries roughly
  **±516,000** — a `long[]` field is really a 20-bit int array. Anything larger is now rejected with
  an `FheException` naming the slot. It used to be encrypted anyway: 1,000,000 decrypted to -32,193,
  and one out-of-range entry corrupted *every other slot in the vector*. Check
  `FheContext.maxSlotValue()` and scale your values, or raise the plaintext modulus.
- **An `int` sum that overflows throws on decrypt, it does not wrap.** Paillier keeps the exact
  sum, so `decryptX()` on a `byte`/`short`/`int`/`long` field whose homomorphic result left the
  type's range throws `ArithmeticException` naming the field (2,000,000,000 + 2,000,000,000 used to
  come back as -294,967,296). Size the field for the largest total, not the largest input: a running
  balance of `int` deposits wants `long` or `BigInteger`. BFV and CKKS integral fields throw too,
  but a BFV result past the slot range (±516,000) has already wrapped mod t under encryption, and
  **that cannot be detected**.
- **Every plaintext overload costs a full encryption.** `addX(5)` is ~330× more expensive than
  `addX(ciphertext)` on a value you already hold (8.1 ms vs 24 µs at Paillier-2048). In a loop,
  encrypt once and pass the `Ciphertext`. Note also that **subtraction costs ~23× an addition** —
  it is a modular inverse, not a modular multiply, so the two are not symmetric.
- **Slow Paillier decrypts** (about 8 ms each at 2048 bits) can be made about 3.6x faster with
  `-Dblindbean.paillier.crt=true`. It is off by default because decrypt timing then depends on the
  secret primes: fine for batch jobs, wrong for a service where a caller can choose ciphertexts and
  time the answer.
- **CKKS is approximate.** `encrypt(3.14159)` then `decrypt` does not return exactly `3.14159`.
  Always assert with a tolerance. Never use CKKS for money or anything requiring an exact value —
  use `BigDecimal` on Paillier for that.
- **Negative numbers need `decryptSigned`.** Paillier's plaintext space is Z_n, so a raw `decrypt`
  returns a residue: `encrypt(-5)` comes back as `n - 5`, a 600-digit positive integer. The generated
  wrappers already use `decryptSigned` for every numeric type, but if you call `PaillierMath`
  directly, use `decryptSigned` for numbers and `decrypt` only for strings and blobs (which are
  unsigned magnitudes and would misread as negative).
- **Noise budget — you get about four multiplies.** Every operation spends budget; multiplies spend
  most of it (additions are nearly free). At zero, SEAL would return a plausible *wrong number*, so
  BlindBean **refuses to decrypt** and throws instead. Watch `FheContext.noiseBudget()` as you chain
  operations — the guard tells you that you ran out, not that you are about to. Raise the polynomial
  modulus degree to buy depth. CKKS has no budget; it decays in precision instead.
- **CKKS depth: two chained multiplies** at degree 8192 and scale 2^40, seven at 16384. One more
  throws `FheException`. Adding or multiplying a fresh value into a product (`mulX` then `addX`) is
  fine. After the last multiply a scalar result past about ±1.37e11 (2^37) wraps and **cannot be
  detected**, so scale the inputs down if results can get there. The scale must be 2^30 to 2^60.
- **Ciphertexts are malleable.** Anyone holding one can add to it. Homomorphic encryption gives you
  *confidentiality*, not integrity or authenticity — if that matters, sign or MAC the value
  separately.
- **Ciphertext expansion.** A ciphertext is far larger than the plaintext (SEAL ones run to hundreds
  of kilobytes). Size your columns accordingly.
- **`FheContext` is `AutoCloseable`** and owns native memory. Use try-with-resources, or let
  `BlindContext.clear()` do it. Leaking it leaks native heap, which the GC will not reclaim.
- **`WrongKeyException`** always means the ciphertext belongs to a different key generation. In
  practice: a rotation re-run (skip the row), or the wrong key bundle loaded.
- **`FheException` at startup** is nearly always the missing native library. The message states the
  detected OS/arch, whether `blindbean.native.path` was set, and where it looked — read it, it is
  written to be actionable.

See `docs/SECURITY-AND-LIMITATIONS.md` in the repo for the full statement of what each scheme does
and does not protect.
