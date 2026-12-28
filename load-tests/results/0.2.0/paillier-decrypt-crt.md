# 0.2.0: opt-in CRT decryption for Paillier (#296)

## What changed

`-Dblindbean.paillier.crt=true` makes `PaillierMath.decrypt` work modulo p² and q² and recombine,
instead of computing `c^λ mod n²`. Each half has a modulus and an exponent half as wide, which is
about an eighth of the multiplication work, and there are two halves.

**It is off by default.** Without the property nothing changes: same formula, same timing.

## Measured

CPU time per decrypt, minimum of 10 runs of 40 decrypts, JDK 25, Windows, every result checked. The
machine was under load, so compare within a row, not across rows:

| Key | Default | CRT | Ratio |
|---|---:|---:|---:|
| 2048, run 1 | 14.8 ms | 4.3 ms | 3.5x |
| 2048, run 2 | 17.6 ms | 4.3 ms | 4.1x |
| 3072, run 1 | 44.1 ms | 12.1 ms | 3.6x |
| 3072, run 2 | 100.8 ms | 27.0 ms | 3.7x |

Setting it up costs 16 to 47 ms once per key pair loaded. Encrypt, add and subtract are unchanged.
The JMH benchmark `paillierDecryptCrt` prices it next to `paillierDecrypt`.

## Why it is not the default

The moduli of the fast path are the secret primes, and `BigInteger.modPow` is not constant-time.
Someone who can submit ciphertexts of their choice and time each decryption precisely can use that to
work out the primes (Brumley and Boneh, "Remote timing attacks are practical", 2003, against RSA with
the same structure). The default works modulo n², which is public. Its exponent is still secret and
it is not constant-time either, so it is the harder target, not an immune one.

Randomising the input of each half would close that gap, but costs as much as it hides: a prototype
measured 1.4x instead of 3.6x. That did not justify a third mode.

Turn it on for batch jobs and for services where nobody outside can both choose what is decrypted and
time it. The log says at INFO when it is on.

## How it stays correct

- p and q are recovered in memory from `n` and `λ`, so the serialized key format is unchanged and
  existing key files work. The product is checked against `n`; if it does not match, a WARNING is
  logged and the default formula is used.
- `PaillierCrtTest` compares both paths at 512, 1024 and 2048 bits on fresh and computed ciphertexts
  and on both ends of the plaintext range.
- A value that shares a factor with `n` is refused by both. Each half checks for its own prime.
- p and q never leave `PaillierCrt`, which has no `toString` and carries an `@AIPrivacy` guardrail.
