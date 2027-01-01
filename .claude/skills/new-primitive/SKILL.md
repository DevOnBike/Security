---
name: new-primitive
description: Checklist for adding a cryptographic primitive or changing an existing one in Heimdall — interface first, a pure .NET and a Bouncy Castle implementation that stay byte-compatible, known-answer tests from the standard, a cross-implementation test, secret handling and documentation. Use when asked to add an algorithm, a mode, a KDF, a signature or KEM scheme, a hasher, or to change the output or wire format of one that exists.
---

# Adding or changing a primitive

Every primitive in this library follows the same shape. Follow the steps in order; each one ends with
something you can run.

## 1. Decide the contract before any code

- Which standard defines it (RFC, FIPS, NIST SP)? Write the reference into the XML doc of the interface.
- What are the limits a caller must respect (messages per key, nonce size, minimum input length, statefulness)?
  They go into the XML doc of the class, as the existing ones do for ChaCha20-Poly1305 and FF1.
- What is the wire format? AEAD payloads are `nonce + tag + ciphertext`. Do not invent a second layout.
- Is it stateful? Then it cannot implement a stateless interface (see `IStatefulSigner` for HSS/LMS).

## 2. Interface first

Put the interface in the `Abstractions/` folder of its area (`Sources/Main/Cryptography/Abstractions`,
`Hashing/Abstractions`, `PostQuantumCryptography/Abstractions`, `PdfSigning/Abstractions`). Design it so that
both a pure .NET and a Bouncy Castle implementation can satisfy it. Keys arrive as `ISecret`; asymmetric keys
travel as DER (PKCS#8 and SubjectPublicKeyInfo) unless the standard defines another encoding.

## 3. Two implementations

- `Microsoft<Name>` on `System.Security.Cryptography`, `BouncyCastle<Name>` on Bouncy Castle.
- Where only one stack supports the algorithm today, ship that one, keep the interface, and say in the XML
  doc and in `AGENTS.md` which side is missing and why.
- Shared logic (framing, validation, constants) goes into an `Abstract<Name>` base class or a constants class
  so the two cannot drift.
- Framework-specific APIs go behind `#if NET11_0_OR_GREATER`, with the test guarded the same way.

## 4. Secrets

- Copy key material into `SafeByteArray.Create(length)` or a `SafeByteSpan` and dispose it on every path.
- Never store a key in a field, log it, or put it into an exception message.
- Compare tags and hashes with `CryptographicOperations.FixedTimeEquals`.
- No `unsafe` in a primitive: the library allows it in `UnsafeNativeMethods.cs` and `SecretPages.cs` only (`AGENTS.md`).

## 5. Tests that must exist before the change is done

| Test | What it proves |
| --- | --- |
| Known-answer test with vectors from the standard, source cited in a comment | The algorithm is the one the standard describes |
| `Implementations_Compare_ShouldWork` | Both implementations produce the same bytes, and each reads the other's output |
| Tamper tests: flip one byte of ciphertext, tag, nonce, signature, associated data | Failures are detected and reported the documented way |
| Wrong key, wrong length, empty input, maximum length | The edges behave as documented |
| Compatibility test with output captured before the change | Existing data still decrypts or verifies (when changing something that exists) |

A change to a primitive without a known-answer test is not allowed. If the standard has no vectors, use
another independent implementation as the oracle and say so.

When the primitive parses anything a caller may have received from outside (a record, a container, a key),
also follow the `fuzz-input` skill.

## 6. Verify

```bash
dotnet build Security.sln
dotnet test Tests/Tests.csproj -f net10.0     # while iterating
dotnet test Tests/Tests.csproj                # both frameworks before you stop
```

Use the `mutate` skill on the known-answer test: change one constant in the implementation and confirm the
test goes red.

## 7. Documentation

- `README.md` and `Sources/Main/README.md` (the second one ships inside the package): one line under the
  right heading, with the standard and the limits.
- `AGENTS.md`: the layout entry, and an invariant when there is something a future change must not undo.
- The list of pinned known-answer tests in `AGENTS.md`.

## Do not

- Change an existing output or wire format without a version marker and a compatibility test.
- "Fix" something that looks unusual without checking the known-answer test first. `HChaCha20` has no final
  state addition on purpose.
- Add a package version anywhere but `Directory.Packages.props`.
