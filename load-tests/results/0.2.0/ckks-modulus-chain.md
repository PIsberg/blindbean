# 0.2.0: CKKS modulus chain with room for the result (#294)

## What changed

`fhe_init_ckks` used a fixed chain, `{60, 40, 40, 60}`, whatever scale it was given. It now derives
the chain from the scale and the degree: `{base, base, level, ..., level, 60}`. At degree 8192 and
scale 2^40 that is `{39, 39, 40, 40, 60}`.

- A **level** prime has as many bits as the scale. Each multiply spends one, and the rescale divides
  by what the multiply added, so the scale stays put.
- The **base** is what is left after the last multiply: scale + 38 bits, in two primes because SEAL
  caps one at 60 bits. The 38 bits belong to the value, sign included, at every scale.
- There are as many levels as fit under SEAL's 128-bit bound for the degree
  (`CoeffModulus::MaxBitCount`: 218 bits at 8192), the bound `BFVDefault` uses. The old chain totalled
  200 bits, so the new one gives up some margin above 128 bits but stays inside the same standard.

## Why

The old base was one 60-bit prime under a 40-bit scale. That leaves 20 bits, so a single encrypted
`double` wrapped at 524,288 after two multiplies, and the wrapped value is an ordinary number.

| | Before | Now |
|---|---:|---:|
| 1,000 × 1,000 × 1 | **-48,576** | 1,000,000 |
| 3,000,000 × 1 at scale 2^60 | **-145,725** | 3,000,000 |
| 3,000,000 × 1 × 1 at scale 2^30 | **3,004,257** | 3,000,000 ± 300 |
| range of one value after the last multiply | ±2^19 | ±2^37 (1.37e11) |
| chained multiplies, 8192 / 2^40 | 2 | 2 |
| chained multiplies, 16384 / 2^40 | 2 | 7 |

The limit still exists and still cannot be detected past it.

## What it costs

Degree 8192, scale 2^40, Windows, JDK 25, CPU time per operation (load-independent; the clock ticks
at about 390 µs per operation here, so read these as rough). Minimum over 3 runs before and 4 after:

| | Before | Now |
|---|---:|---:|
| ciphertext | 331 KB | 393 KB (+19%) |
| encrypt | 7.0 ms | 7.4 ms |
| multiply | 5.1 ms | 8.2 ms (1.6x) |
| product + fresh value | 1.2 ms | 1.6 ms |
| decrypt | 2.0 ms | 2.0 ms |

More depth at a larger degree has a price too. Measured key bundle and ciphertext at scale 2^40:
2 MB and 384 KiB at 8192, 20 MB and 1.7 MiB at 16384, 172 MB and 7.5 MiB at 32768.

## Compatibility

CKKS key bundles and ciphertexts written with the old chain cannot be read: SEAL ties both to the
exact primes. No version had been published when this changed. BFV and Paillier are unaffected. The
`CKKS` rows in `results/0.1.0/` were measured on the old chain.
