---
name: fuzz-input
description: Feed a parser or validator deliberately malformed input and require it to fail cleanly — truncation, a lying length or count, absurd numbers, deep nesting, a decompression bomb, a cycle, a second spelling of the same value. Use before shipping or changing anything that reads data a caller may have received from outside (PDF documents, stored password records, AEAD and streaming containers, keys, signatures, timestamp responses). A review reasons about the code; this runs bytes through it, and the two do not replace each other.
---

# Hostile-input tests

## The contract to test

For every entry point that takes outside data, exactly one of these may happen:

1. It works.
2. It fails with the **documented** exception type (`FormatException` or `NotSupportedException` for PDF
   documents, `ArgumentException` for malformed arguments, `CryptographicException` for failed authentication)
   or returns the documented negative result (`false` from `Verify`, `IsValid == false`).

Never: a crash of the process (stack overflow), an out-of-memory condition, a hang, an exception type that
leaks an implementation detail (`IndexOutOfRangeException`, `InvalidCastException`, `NullReferenceException`,
`OverflowException`, `KeyNotFoundException`, `IOException`), or a positive answer for input that should be
rejected.

## Where outside data enters this library

| Area | Entry points | Parser |
| --- | --- | --- |
| PDF signing and validation | `IPdfSigner.Sign`, `IPdfSignatureValidator.Validate` | `Sources/Main/PdfSigning/PdfStructure.cs`, `PdfScanner.cs`, `PdfStreamDecoder.cs`, `PdfBytes.cs`, `AbstractPdfSignatureValidator.cs` |
| CMS and timestamp tokens | The two `*PdfSignatureValidator` classes, the two `*TimestampClient` classes | Runtime and Bouncy Castle ASN.1 decoders |
| Password records | `IPasswordHasher.Verify` | `Sources/Main/Hashing/Pbkdf2PasswordHasher.cs`, `Argon2idPasswordHasher.cs` |
| Text with a format | `EmailFpe`, `CreditCardFpe` | `Sources/Main/FormatPreservingEncryption/` |
| AEAD payloads and streams | `Decrypt` of each AEAD, `IStreamingAead` | `Sources/Main/Cryptography/Abstract*.cs` |
| Keys, signatures, ciphertexts | `ISigner.VerifySignature`, the KEM and hybrid decryptors | `Sources/Main/PostQuantumCryptography/` |

## The corpus: name each case, do not rely on chance

Start from a **valid** input and change one thing, so the only possible reason for rejection is the property
under test.

| Case | How |
| --- | --- |
| Truncation | Cut at every structural boundary and at random offsets |
| Lying length or count | Declare more than is there, less than is there, zero, `int.MaxValue`, 2^31, a negative number |
| Lying offset | Point before the start, past the end, at itself |
| Deep nesting | 50 000 opening brackets or dictionaries |
| Cycle | An object that refers to itself; a chain that returns to its start |
| Amplification | One large object referenced 100 000 times; a tiny stream that inflates to gigabytes |
| Absurd work factor | Iterations, memory, parallelism at and one above each bound; a genuine record so only the bound can say no |
| Second spelling | `+1000`, ` 1000`, `1000 `, non-ASCII digits, padded and unpadded Base64, empty segments |
| Wrong type | A number where a dictionary is expected, a name where an array is expected |
| Trailing data | Bytes after the logical end: after the DER in a signature, after the last signature of a document |
| Every byte in turn | For a small valid input, replace each byte with `0x00`, `0x20` and `0xFF` |
| Seeded random damage | A few hundred rounds of random byte flips and truncation with a fixed seed |

## Writing the tests

- One test per named case, in a hostile-input test class next to the area's other tests. Where the area has
  one already, extend it.
- Run every case against **both** implementations of a pair. They must fail the same way.
- Assert the specific outcome: the exception type, or `false` plus the error text that names the reason.
- Bound the time with a stopwatch where the risk is CPU. Choose a bound that the attack would exceed by an
  order of magnitude, not one that only fails on a slow machine.
- For "accepts anything well-formed", add the positive twin of each negative case (the value exactly at the
  bound is accepted), so the bound cannot silently tighten.
- A helper that accepts only the documented exception types keeps the random-damage tests honest: any other
  exception fails the test with its type and message.

## Prove the tests bite

A hostile-input test that passes on the unprotected code is decoration. Before you stop:

1. Remove or weaken the check the test is meant to guard (in a scratch worktree, or temporarily with a
   backup), and confirm the test fails. The `mutate` skill gives the guards.
2. For stack-overflow cases the test host crashes instead of failing; that counts, and it is why these cases
   need a nesting limit, not a `catch`.

## Report

For each entry point: the cases run, the outcome, and the cases that could not be built. For each defect:
the reproducing input (as code that builds it, not as a binary blob), what happened, and the fix.
