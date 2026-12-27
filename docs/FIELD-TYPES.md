# Supported Field Types

> Extracted from `CLAUDE.md` so the always-loaded context stays small. Linked from the topic index there.

The scheme is decided by the field's type, and the processor fails the build on a wrong pairing.
`@Homomorphic(type = X.class)` names the *plaintext* type; the field itself is always a `String`
holding hex.

| Type | Scheme | Arithmetic |
|---|---|---|
| `byte`/`short`/`int`/`long`/`BigInteger` (+ boxed), `BigDecimal`, `Duration` | PAILLIER | add, sub |
| `String`, `byte[]`, `boolean`, `Instant`, `LocalDate` | PAILLIER | none |
| `float`/`double` (+ boxed), `float[]`, `double[]` | CKKS | add, sub, mul |
| `long[]`, `int[]`, `short[]` | BFV | add, sub, mul |

The per-type **encoding** column and the consumer-facing scheme-choice guidance live in the bundled `blindbean` skill, which carries the same mapping in more detail — don't duplicate it here.

Any other `type()`, and `BigInteger` on BFV or CKKS, fails the build. It used to fall through to the
scheme's default mapping, so `type = UUID.class` compiled and generated `encryptX(BigInteger)`.
Omitting `type()` still asks for that default on purpose. A new type has to be added to
`HomomorphicProcessor.SUPPORTED_TYPES` as well as to the emitters.

Rules worth knowing before adding another type:

- **Arithmetic is generated only where it means something.** `Instant` and `LocalDate` are *points* —
  adding two of them is nonsense — so no `addX` is emitted. `Duration` is a *quantity*, so it is.
  Strings and blobs get none either: adding two encodings corrupts them.
- **Paillier is signed, but only through `decryptSigned`.** Its plaintext space is Z_n, so a raw
  `decrypt` returns a residue and `encrypt(-5)` comes back as `n - 5`. Every *numeric* decode in the
  generated code goes through `PaillierMath.decryptSigned` (balanced representation). Strings and
  `byte[]` must keep using plain `decrypt` — they are unsigned magnitudes, and a blob with the top
  bit set would otherwise read as negative.
- **A Paillier integral field refuses to decrypt a result outside its range.** Paillier holds the
  exact sum, so `byte`/`short`/`int`/`long` (and boxed) decoders check it against the field's
  width and throw `ArithmeticException` naming the field, rather than narrowing to a plausible
  wrong number the way Java's own `int` arithmetic wraps: two `int` fields at 2,000,000,000 added
  homomorphically used to decrypt as -294,967,296. The ciphertext is untouched, so widening the
  field type (or reading it as `BigInteger`) recovers the exact value. `LocalDate` applies the same
  check against `long`, and `Instant`/`Duration` against `long` seconds.
- **BFV and CKKS integral fields refuse it too.** `byte`, `short` and `short[]` on BFV, and
  `byte`/`short`/`int`/`long` on CKKS, throw the same `ArithmeticException` (naming the slot for an
  array). They used to narrow with a cast: two `short` fields at 30,000 decrypted as -5,536. What no
  check can catch is a BFV sum past the slot range itself (about ±516,000): it is computed mod t
  under encryption and comes back as an ordinary, wrong slot value.
- **`Instant` and `Duration` are exact to the nanosecond.** They encode as nanoseconds
  (`seconds * 10^9 + nano`), so `Instant.now()` and `Duration.ofNanos(1500)` round-trip exactly; they
  used to encode as milliseconds and silently drop the rest. Nothing in a Paillier ciphertext says
  which unit it holds, and a marker inside the plaintext would cancel out in `Duration` subtraction,
  so the unit lives in the stored column: a new value is the hex marker `4242544e01` ("BBTN", v1)
  followed by the ciphertext hex. A column without it was written by the millisecond encoding and
  still decrypts correctly. `getCiphertextX()` always hands out nanoseconds (a legacy value is
  re-encrypted on the fly), so `addX`/`subX` never mix units and rewrite the column in the new form;
  `rotateX` keeps each column's unit as it is. The one unguarded path: a raw legacy `Ciphertext`
  built by hand from an old column and passed to `addX(Ciphertext)` is read as nanoseconds. Use
  `getCiphertextX()` on the source wrapper instead.
- **The Paillier modulus caps every plaintext at (n-1)/2 in magnitude.** `PaillierMath.encrypt`
  refuses anything wider instead of reducing it mod n. For a `String` or `byte[]` that is 255 bytes
  at the 2048-bit default; see `SECURITY-AND-LIMITATIONS.md`.
- **A `String` may not start with U+0000.** Its UTF-8 bytes are stored as an unsigned magnitude,
  which has no leading zero bytes, so `"\u0000abc"` used to decrypt as `"abc"`. `encryptX` now
  throws `IllegalArgumentException` naming the field instead (#222). A NUL anywhere else
  round-trips. `byte[]` has no such limit: it carries a `0x01` marker byte for exactly this reason,
  which `String` never got, and adding one now would change the format of every stored String.
- **A BFV slot is ~20 bits, not 64.** `PlainModulus::Batching(degree, 20)` gives t ≈ 1,032,193, so a
  slot holds about ±516,000. `FheContext.encryptLongArray` now rejects anything larger — before the
  guard SEAL reduced it mod t and returned a plausible wrong number, and a single out-of-range entry
  corrupted every other slot in the vector. `maxSlotValue()` reports the limit.
- **CKKS has degree/2 slots**, not degree (complex-conjugate symmetry), and is approximate — never
  use it for money. `BigDecimal` on Paillier is the exact option.
- **An integral or `boolean` field on CKKS decodes by rounding to the nearest integer.** An
  encrypted 42 decrypts to 41.9999999 about as often as to 42.0000001, so the cast the decoder
  used to apply returned 41 about half the time, and an encrypted `false` (0.0 plus noise) read as
  `true`. Rounding is exact while the accumulated error stays below 0.5.
- `byte[]` is deliberately a Paillier **blob**, not a BFV vector; use `short[]`/`int[]` for small
  integer vectors.

**Composition (`@BlindNested`).** A field whose type is itself a `@BlindEntity` gets an accessor
returning that entity's wrapper (`order.customer().subBalance(...)`), so the whole inner API is
reachable without wrapping by hand at every call site. It writes through to the same object; a null
nested entity yields a null wrapper. Explicit by design — the processor does not hunt for
`@BlindEntity`-typed fields on its own, and a field may not be both `@Homomorphic` and
`@BlindNested`.

**Inheritance.** `@Homomorphic` and `@BlindNested` fields declared on a superclass of a
`@BlindEntity` are generated into the entity's wrapper, through the inherited `getX`/`setX`. The
superclass itself needs no annotation and may be abstract. Before #99 the processor read only the
entity's own declared fields, so an inherited one was silently left without an API. Two cases are
compile errors rather than broken generated code: a superclass field whose name a subclass
redeclares (the wrapper could not tell them apart), and an inherited accessor the wrapper cannot
call, which means one that is neither public nor declared in the entity's package (a `protected`
getter in another package's base class, for instance). The "not inside a @BlindEntity class"
warning now fires only when no entity in the compilation extends the declaring class.

**Records are unsupported by construction**, not by omission: the wrapper stores each ciphertext with
`entity.setX(hex)`, and a record's components are final. Supporting them means a different generated
API that returns a new record rather than mutating one. The processor rejects them with that reason
rather than a bare "only applies to classes".
