# Hardening plan: 11.2.0 and what follows

Origin: an external, read-only review of master after the 11.1.0 release (PDF signing, symmetric crypto, hashing, PQC, CI). Work happens on branch `hardening_11_1_1`, one commit per stage, pushed to that branch only. Nothing is merged or published without an explicit go-ahead.

## Ground rules

- Hostile-input tests are written first (they must fail on the current code), then the fix, then a green run on net10.0 and net11.0.
- Every parser or validator failure on malformed input ends in `FormatException` (PDF) or a documented exception; never StackOverflow, OutOfMemory or a raw IndexOutOfRange.
- Limits live in one internal place (`PdfLimits`) so they can later be exposed through an options type.
- Behaviour changes that can flip a verdict are listed in the release notes.
- A fresh read-only review of the diff runs before anything is called done.

## Stage 1: PDF hardening (version 11.2.0)

- Recursion depth limit (64) in `PdfScanner` for arrays and dictionaries.
- `/Size` becomes max(trailer /Size, highest known object number + 1), so a lying trailer cannot make the signer overwrite objects.
- `/M` date parsing: ASCII digits only, FormatException handled, so a crafted date yields "invalid", not an exception.
- Padding after the DER in `/Contents` must be zero, otherwise the signature is reported invalid.
- Chain building: `DisableCertificateDownloads` on by default (no AIA fetches from untrusted files), explicit opt-in option, URL retrieval timeout.
- Total decompression budget per document; `/N` and xref-stream entry counts checked against the data and `/Size`; object-parse cache so repeated references cannot amplify work; cap on the number of signatures validated.
- Checked arithmetic for offsets and lengths read from the file; malformed input surfaces as FormatException.
- Stricter `IsValid`: a signature is invalid when unsigned content follows the last signature. Earlier signatures stay valid when later signatures cover the rest. `CoversWholeDocument` keeps its meaning.
- Policy against weak algorithms: SHA-1/MD5 digests and RSA below 2048 bits are errors unless the caller opts in. `signingCertificateV2` becomes mandatory for `ETSI.CAdES.detached`.
- Signer certificate purpose: key usage and extended key usage must allow document signing, with an opt-out.
- Signing side: temp and spool files created owner-only on Unix, in-place signing keeps the original file mode, DocMDP level-1 detection parses the dictionaries instead of a regex, `/Rect` uses the invariant PDF number writer with clamped coordinates, `FieldName` rejects `.`.
- Documentation: `Sign(Stream, Stream)` may leave partial output on failure, so use the path overload when atomicity matters.
- Tests: new hostile-input suite (deep nesting, huge counts and lengths, overflowing offsets, cycles, Unicode digits, trailing data after the DER, SHA-1 and RSA-1024 signatures, appended unsigned revision, lying /Size, decompression bombs).
- `AGENTS.md` gets the hostile-input convention; README and release notes describe the `IsValid` change.

## Stage 2: hashers and EmailFpe

- PBKDF2: cap the hash and salt length on verify, validate options in the constructor and check creation values against the verify bounds.
- Argon2id: verify bounds derived from the configured parameters instead of 1 GiB, same length caps, catch only parse and format exceptions so OutOfMemory propagates, validate options.
- EmailFpe: split on the last `@` instead of `MailAddress`, so any output of the cipher can be decrypted; opt-in host-case normalisation for the tweak; the alphabet and existing ciphertexts stay unchanged; document that FPE is unauthenticated.
- Tests for each of the above, including records an attacker or a config change could produce.

## Added on 2026-12-22 (version 11.2.0, owner's decisions)

- Done in 11.2.0: `PdfValidationOptions.ValidateCertificateChain` defaults to `true`. With default options a signature whose certificate does not chain to `TrustedCertificates` (or the operating system's trust store) is invalid; integrity-only validation is the explicit opt-out. Revocation checking stays off by default.
- Done in 11.2.0: `PdfValidationOptions.MaxDocumentLength` (default 256 MiB, `PdfLimits.DefaultMaxDocumentLength`) bounds the document for all three `Validate` overloads; a larger document raises `FormatException`.

Version 11.2.0 is not released.

## Deferred findings of the key and signature tests (2026-12-22)

Source: `Tests/Pqc/HostileKeyAndSignatureTests.cs` (commits `fc8e800`, `0153e95`), which recorded nine behaviours (K-1 to K-9) of the code that takes keys, signatures and encapsulations from outside. The findings are listed in `compliance/cra/02-risk-assessment.md`, section 6.24. Owner's decision of 2026-12-22: fix everything from medium upward now, in this pull request; the minor findings can wait and are written down here as work to do.

Done in 11.2.0 (commits `886797c` and `d00ce82`; tested; independent review done on 2026-12-22; version 11.2.0 is not released):

- [x] K-1, one message had several valid hybrid ciphertexts. The key of `HybridEncryptor`/`HybridDecryptor` and of `PqcEnvelopedCryptoService` is now bound to both encapsulations (`HybridKeyAgreement.BindingInfo`: a label followed by SHA-256 of the length-prefixed encapsulations, in the KDF info or context). Format: a ciphertext written by 11.2.0 cannot be read by an earlier version, so update the readers before the writers. A ciphertext written by an earlier version is still read by default, through one more attempt with the earlier derivation; the constructor overloads with `acceptLegacyKeyDerivation: false` refuse it. Tests: `Tests/Pqc/HybridKeyBindingTests.cs`, `Tests/Pqc/PqcEnvelopeExtensionTests.cs`, earlier ciphertexts in `Tests/Pqc/HybridLegacyVectors.cs`.
- [x] K-4, undocumented exception types from the ephemeral key of a ciphertext. On the recipient side every defect of that key now raises `CryptographicException` (`HybridKeyAgreement.Agree`). Errors of the caller's own private key keep their types. Tests: `Tests/Pqc/HostileKeyAndSignatureTests.cs`.
- [x] Findings of the review of that fix: R-1 (an override of `DeriveKey(byte[])` alone was bypassed: the overload is marked obsolete and the contract is documented), R-2 (`CreateLegacyKeyWrappingKeyForDecryption` is `protected virtual`), R-3 (a comment), the `HybridDecryptor` part of R-4 (one plaintext buffer for both attempts) and R-7 (zeroing of secrets on two paths). Details: `compliance/cra/02-risk-assessment.md`, section 6.24.

To do. Every item below is not started and needs the owner's go-ahead. "Proposed fix" and "Target" are recommendations of the main session of 2026-12-22; the owner has not decided them. Effort: S is one working day or less, M is up to about two weeks, L is more. A fix of a finding K-n has to change the test that pins the behaviour today (`Tests/Pqc/HostileKeyAndSignatureTests.cs`).

- [ ] **K-2: the .NET classes accept a key of another parameter set.**
  - What: `MicrosoftMlDsaSigner` verifies an ML-DSA-44 signature, and `MicrosoftMlKemEncapsulation` encapsulates to an ML-KEM-512 or ML-KEM-1024 key. The Bouncy Castle classes refuse.
  - Where: `Sources/Main/PostQuantumCryptography/MicrosoftMlDsaSigner.cs`, `MicrosoftMlKemEncapsulation.cs`. Tests: `MicrosoftMlDsaSigner_Should_ReturnTrue_ForKeyOfAnotherParameterSet`, `MicrosoftMlKemEncapsulation_Should_Encapsulate_ForKeyOfAnotherParameterSet`.
  - Why deferred: graded minor (owner's decision above).
  - Proposed fix: check the parameter set of the key against the configured one and refuse another, as the Bouncy Castle classes do.
  - Effort: S. Target: the next version after 11.2.0.
  - State: not started; needs the owner's go-ahead.
- [ ] **K-3: null data verifies as the empty message.**
  - What: in the Bouncy Castle ML-DSA and SLH-DSA signers a signature over the empty message verifies for null data.
  - Where: `Sources/Main/PostQuantumCryptography/MlDsaSigner.cs`, `SlhDsaSigner.cs`. Tests: `MlDsaSigner_Should_ReturnTrue_ForNullDataWhenSignatureCoversEmptyMessage`, `SlhDsaSigner_Should_ReturnTrue_ForNullDataWhenSignatureCoversEmptyMessage`.
  - Why deferred: graded minor.
  - Proposed fix: refuse null data with an argument exception.
  - Effort: S. Target: the next version after 11.2.0.
  - State: not started; needs the owner's go-ahead.
- [ ] **K-5: `InvalidCastException` for a well-formed key of another algorithm.**
  - What: the key parses, then an unchecked cast to the expected key type fails.
  - Where: `Sources/Main/PostQuantumCryptography/MlDsaSigner.cs`, `SlhDsaSigner.cs`, `Ed25519Signer.cs`, `MlKemEncapsulation.cs`. Tests: `BouncyCastleSigner_Should_ThrowInvalidCastException_ForPublicKeyOfAnotherAlgorithm`, `MlKemEncapsulation_Should_ThrowInvalidCastException_ForPublicKeyOfAnotherAlgorithm`, `MlKemEncapsulation_Should_ThrowInvalidCastException_ForPrivateKeyOfAnotherAlgorithm`.
  - Why deferred: graded minor.
  - Proposed fix: check the key type and throw a documented exception.
  - Effort: S. Target: the next version after 11.2.0.
  - State: not started; needs the owner's go-ahead.
- [ ] **K-6: `NullReferenceException` for null arguments.**
  - What: null arguments give `NullReferenceException` in many places instead of an argument exception.
  - Where: the signers and key encapsulation classes in `Sources/Main/PostQuantumCryptography/`, `HybridDecryptor.cs`, `PqcEnvelopedCryptoService.cs`. Tests: `BouncyCastleSigner_Should_ThrowNullReferenceException_ForNullSignature`, `BouncyCastleSigner_Should_ThrowNullReferenceException_ForNullPublicKey`, `Kem_Should_ThrowNullReferenceException_ForNullKeyObject`, `HybridDecryptor_Should_ThrowNullReferenceException_ForNullArgument`, `PqcEnvelopedCryptoService_Should_ThrowNullReferenceException_ForNullEnvelope`.
  - Why deferred: graded minor.
  - Proposed fix: argument checks at the public entry points.
  - Effort: M (many entry points). Target: the next version after 11.2.0.
  - State: not started; needs the owner's go-ahead.
- [ ] **K-7: no single exception type for a bad ciphertext.**
  - What: several exception types leave the two `Decrypt` methods. After the fix of K-4 a post-quantum encapsulation or a nonce of a wrong length still gives `ArgumentException`. `BouncyCastleAesKeyWrap.Unwrap` throws `InvalidCipherTextException` where `MicrosoftAesKeyWrap` throws `ArgumentException` or `CryptographicException`.
  - Where: `Sources/Main/PostQuantumCryptography/HybridDecryptor.cs`, `PqcEnvelopedCryptoService.cs`; `Sources/Main/Cryptography/BouncyCastleAesKeyWrap.cs`, `MicrosoftAesKeyWrap.cs`. Tests: `PqcEnvelopedCryptoService_Should_ThrowPinnedException_ForDamagedField`, `HybridDecryptor_Should_ThrowArgumentException_ForEmptyOrWrongLengthPqcEncapsulation`, `BouncyCastleAesKeyWrap_Should_ThrowInvalidCipherTextException_ForRandomInputOfValidLength`, `MicrosoftAesKeyWrap_Should_ThrowDifferentExceptions_ForTruncatedOrExtendedWrappedKey`.
  - Why deferred: graded minor, and it changes exception types that callers can catch. The ChaCha20 tests pin `InvalidCipherTextException` too (`Tests/Cryptography/CryptographyTests.cs`).
  - Proposed fix: first a short plan (skill `spec`): one documented exception type for each operation, and which version may change what callers catch. Then the change.
  - Effort: S for the plan, M for the change. Target: not set; the plan comes first.
  - State: not started; needs the owner's go-ahead.
- [ ] **K-8: the key classes validate nothing and keep the caller's array.**
  - What: `AsymmetricPublicKey` and `AsymmetricPrivateKey` accept any content and store the caller's array; `Dispose` of a private key wipes the caller's buffer.
  - Where: `Sources/Main/Cryptography/Contracts/AsymmetricPublicKey.cs`, `AsymmetricPrivateKey.cs`. Tests: `AsymmetricPublicKey_Should_AcceptAnyContent_ForEmptyTruncatedOrRandomInput`, `AsymmetricPrivateKey_Should_AcceptAnyContent_ForEmptyTruncatedOrRandomInput`, `AsymmetricKey_Should_KeepCallerArray_ForContent`.
  - Why deferred: graded minor; a copy changes who owns the buffer.
  - Proposed fix: document the ownership of the array now; consider a copy in 12.0.
  - Effort: S for the documentation, M for the copy. Target: documentation in the next version after 11.2.0; the copy in 12.0.
  - State: not started; needs the owner's go-ahead.
- [ ] **K-9: the Bouncy Castle ML-DSA signer accepts a BER-encoded key.**
  - What: one key has several accepted encodings. The .NET class refuses a BER-encoded key.
  - Where: `Sources/Main/PostQuantumCryptography/MlDsaSigner.cs`. Tests: `MlDsaSigner_Should_ReturnTrue_ForBerEncodedPublicKey`, `MicrosoftMlDsaSigner_Should_ThrowCryptographicException_ForBerEncodedPublicKey`.
  - Why deferred: graded minor.
  - Proposed fix: accept the behaviour and document it.
  - Effort: S. Target: the next version after 11.2.0.
  - State: not started; needs the owner's go-ahead.
- [ ] **Binding the recipient's public keys into the hybrid key derivation.**
  - What: the fix of K-1 binds the key to both encapsulations, not to the public keys of the recipient. ML-KEM binds its own key inside the KEM; the classical half does not.
  - Where: `Sources/Main/PostQuantumCryptography/HybridKeyAgreement.cs` (`BindingInfo`), `HybridEncryptor.cs`, `PqcEnvelopedCryptoService.cs`.
  - Why deferred: it is a further change of the ciphertext format.
  - Proposed fix: add the public keys to the binding together with a versioned format (see "Queued after stages 1 and 2").
  - Effort: L. Target: 12.0.
  - State: not started; needs the owner's go-ahead.
- [ ] **R-4 (review of the fix), envelope part: a forged or earlier envelope costs twice in the default mode.**
  - What: when the tag check with the bound key fails and earlier envelopes are accepted, `PqcEnvelopedCryptoService` runs the key agreement and the decapsulation a second time, about twice the processor time (the reviewer's statement).
  - Where: `Sources/Main/PostQuantumCryptography/PqcEnvelopedCryptoService.cs` (`CreateLegacyKeyWrappingKeyForDecryption`).
  - Why deferred: graded low by the reviewer; `acceptLegacyKeyDerivation: false` avoids it.
  - Proposed fix: recover the two secrets once and derive both keys from them.
  - Effort: S. Target: the next version after 11.2.0.
  - State: not started; needs the owner's go-ahead.
- [ ] **R-5 (review of the fix; existed before): an EC ephemeral key with explicit curve parameters is expensive to refuse.**
  - What: an ephemeral key with curve parameters chosen by the sender costs 30 to 70 ms before it is refused, against 0.14 ms for an honest key (the reviewer's measurement, not repeated).
  - Where: `Sources/Main/PostQuantumCryptography/HybridKeyAgreement.cs` (`Agree`, recipient side).
  - Why deferred: graded low by the reviewer; a stricter check needs a compatibility check for earlier ciphertexts.
  - Proposed fix: refuse curve parameters that are not the named curve of the recipient's key.
  - Effort: M. Target: not set.
  - State: not started; needs the owner's go-ahead.

### Found while the documentation comments were written (2026-12-22)

Commit `b0ad808` added documentation comments. The comment audit reported the points below. Each was checked in the code on 2026-12-22 where the entry says "confirmed". The first is done (owner's instruction of 2026-12-22); the other five are not started and need the owner's go-ahead. The proposed fixes are suggestions; nobody decided them.

- [x] **`BouncyCastleHkdfKeyDerivationFunction` copied the key material and did not zero the copy.**
  - What and where: `Sources/Main/Cryptography/BouncyCastleHkdfKeyDerivationFunction.cs` passed `ikm.ToArray()` to `HkdfParameters` and never zeroed that array. Confirmed before the fix.
  - Done in commit `b6443eb` (11.2.0, not released): `DeriveKey` keeps the copy in a variable and zeroes it in a `finally` block (`CryptographicOperations.ZeroMemory`).
  - Limit that stays: the copies that Bouncy Castle makes of the key material inside its own objects cannot be reached; they stay in memory until they are collected. Since 11.3.0 `Tests/SecretWipeTests.cs` observes the wipe of the copy that the library makes.
- [ ] **`PasswordHasherOptions.Default` and `Argon2PasswordHasherOptions.Default` are shared mutable instances.**
  - What and where: both are `public static readonly` fields named `Default`, made with `new()`, on classes whose properties have public setters (`Sources/Main/Hashing/PasswordHasherOptions.cs`, `Argon2PasswordHasherOptions.cs`), so a change through `Default` reaches every user of it. Confirmed.
  - Proposed fix: return a new instance from `Default`, or make the properties init-only (a change of the public API, so a major version). Effort: S to M.
  - State: not started; needs the owner's go-ahead.
- [ ] **`IPqcEnvelopedCryptoService.Decrypt` cannot take an expected AAD.**
  - What and where: `Sources/Main/PostQuantumCryptography/IPqcEnvelopedCryptoService.cs` has `Decrypt(PqcEnvelopedEncryptedData encrypted)` only; the caller must compare `Aad` of the envelope with the value it expects. Confirmed. The queued item "expected-AAD in the enveloped service" below is the same work.
  - Proposed fix: an overload with the expected AAD. Effort: S.
  - State: not started; needs the owner's go-ahead.
- [ ] **Streaming `Decrypt` raises `EndOfStreamException` for a truncated header.**
  - What and where: `Sources/Main/Cryptography/AbstractStreamingAesGcm.cs` reads the header with `ReadExactly`; other truncation is a `CryptographicException`. The class comment states it. Confirmed.
  - Proposed fix: decide whether to translate it to `CryptographicException`; it belongs with the plan for K-7. Effort: S.
  - State: not started; needs the owner's go-ahead.
- [ ] **`IKeyDerivationFunction` maps `label` and `context` differently in its implementations.**
  - What and where: `Sources/Main/Cryptography/MicrosoftHkdfKeyDerivationFunction.cs` uses `label` as the HKDF salt and `context` as the HKDF info; `Sp800108HmacCounterKeyDerivationFunction.cs` passes them as label and context of SP 800-108. Confirmed for these two files; `BouncyCastleHkdfKeyDerivationFunction.cs` passes them to `HkdfParameters` in the same order as salt and info.
  - The comment of the interface states the mapping since commit `b0ad808`. What stays: a caller who changes the implementation gets other keys for the same inputs.
  - Proposed fix: none in code for 11.x; decide for 12.0 whether the interface keeps two meanings. Effort: S to decide.
  - State: not started; needs the owner's go-ahead.
- [ ] **`AGENTS.md` and the comment of `HssKeysGenerator` say that HSS/LMS keys use the RFC 8554 binary encodings.**
  - What and where: `Sources/Main/PostQuantumCryptography/HssKeysGenerator.cs` and `HssSigner.cs` take the bytes of the keys from Bouncy Castle (`HssPublicKeyParameters.GetEncoded()`, `HssPrivateKeyParameters.GetEncoded()`) and read them back with `GetInstance`. Confirmed: the private key, with its state, is whatever Bouncy Castle writes, and the library defines no layout of its own. Not checked for this entry: the layout itself against RFC 8554 (reported by the comment audit: the private key is Bouncy Castle's own state encoding).
  - Proposed fix: say "the encodings of Bouncy Castle (`GetEncoded`); the public key and the signature follow RFC 8554, the private key is Bouncy Castle's own state encoding" in `AGENTS.md` and in the class comment, after a check of the public key and signature layout.
  - Effort: S.
  - State: not started; needs the owner's go-ahead.

## Findings of the review of the released 11.2.0 (2027-01-01)

Source: three read-only reviews of `master` at 11.2.0 (symmetric code, post-quantum code, PDF code), run on Windows. One finding was graded high, seven medium, the rest low. Register entries: HEIM-2027-001 to HEIM-2027-003.

Done in 11.3.0 (owner's instruction of 2027-01-01: fix the high and the medium findings in the open pull request). Each has a test that fails on the code of 11.2.0, shown by a mutation run.

- [x] H1, `MlKemEnvelopedCms.Decrypt` let the platform search the certificate stores for a key. It now decrypts the ML-KEM recipient of the given certificate with that key only. Checked in a Linux container with OpenSSL 3.5.10; the CI runners cannot run the ML-KEM path.
- [x] M1, the streaming AEAD accepted an empty or short key. Floor of 32 bytes.
- [x] M2, FF1 had no useful upper length. Bound of 256 characters; a subclass can raise `MaxLength`.
- [x] M3, the weak-digest policy of the PDF validator was a list of refused names on a field the signature does not cover. It is a list of accepted digests now.
- [x] M4, a time stamp with an earlier time, under the key of an expired issuer, made an expired signer valid. The authority is checked at the time of verification, and `TrustedTimestampCertificates` gives it anchors of its own.
- [x] M5, an authority that did not finish its answer blocked `Sign`. `RequestTimeout`, 30 seconds.
- [x] M6, `BouncyCastleTimestampClient` did not check the signature of the token. It does, and it raises `CryptographicException` only.
- [x] M7, the random source of the Bouncy Castle based classes read the operating system once. It reads it before each output.
- [x] Found by the independent review of these fixes, and corrected with them: the weak-algorithm policy did not look at the time-stamp token (digest, imprint, authority key, a second extended key usage), and the two validators disagreed there; a token of the future made a certificate valid before its time; the size rule was asked of RSA and EC keys only (DSA with 1024 bits passed the Bouncy Castle validator); on a real connection the synchronous time-stamp call returned an answer that was complete after the limit.

Done in 11.3.0 after a study of how to hold secrets in process memory (2027-01-01; `SecureString` is not recommended for new code, and on Linux and macOS it does not encrypt):

- [x] Key material, level 1: a `Span` overload of `IKeyDerivationFunction`, and buffers that never move for the sub-key of the streaming AEAD, the keys and the combined secret of `PqcEnvelopedCryptoService`, generated private keys and `ISecret.GetBytes()`. An independent review of the change added two rules: the fallback overload refuses a key of another length than the request, and `PqcEnvelopedCryptoService.Decrypt` refuses a wrapped key that is not a key length of AES before it allocates. The limits are stated on `SafeByteArray`. Tests: `Tests/SecretMemoryTests.cs`.
- [x] Key material: the secrets that one class gives to the next as `byte[]` (shared secrets of the KEM classes and of the key agreement, the unwrapped key of the key wrap, the updated private key of HSS/LMS, the password bytes of Argon2id) are in buffers that never move, through the internal `SecretBytes`; the two classes that left a copy without a wipe are corrected. `SafeByteArray` stays out of public signatures and out of fields: a disposed-checking type for that is a subject of level 2.
- [x] Key material: every secret buffer on the heap is allocated in one place (`SecretBytes`, also for `SafeByteArray.Create`), which reports it to the tests. `Tests/SecretWipeTests.cs` reads all buffers of an operation after it, also after a failure, and requires zeros. The compiler rule `HMD006` reports a new ordinary `byte[]` for a value that is a secret by its name. Limits: the rule reads names and does not follow a value; the tests do not see a secret in an ordinary array, a buffer on the stack, the copies inside Bouncy Castle and the platform, nor a wipe on a failure that comes before the first byte is written.

To do. Every item below is not started and needs the owner's go-ahead. They were graded low. An item is named here by its subject only; the description and the measurements are not in this repository until the item is fixed.

- [x] PDF validation: the cost of the work for a document with many signature fields (done on 2027-01-02 for 11.3.0, on the owner's order). The validators digested the whole document for each signature, so 100 signatures of 48 MB cost 14 seconds with Bouncy Castle, genuine or not. Now `SignedDocument` keeps the digest of the bytes before each `/Contents` gap, `PdfSignatureBudget` bounds the digested bytes and the RSA keys of a document, fields that name one signature share its check, and `CmsBounds` bounds one CMS structure. With the same order: the walk through the form fields ended after 10,000 fields and said nothing; it reads 500,000 now and refuses more. Tests: `SignatureWorkTests`, `SignedAttributesTests`, `CmsBoundsTests`, `FormFieldWalkTests`. Old and new code gave the same verdict for 75,496 documents (39 kinds of signature, whole and damaged), except for the signatures with two digest attributes, which the platform class refuses now, and for 28 damaged files in which the two digest algorithms of a signer are not the same, which the Bouncy Castle class refuses now.
  An independent read-only review of this change (2027-01-02, agent `hostile-input-reviewer`) gave three points that are corrected in the same commit. The Bouncy Castle class believed the digest that the signature algorithm names while the policy read another field, in 11.2.0 already and after the change in more cases (`SignerAlgorithms`, tests: `SignerAlgorithmsTests`; register entry HEIM-2027-002). Elements without content in a CMS structure, slow digest algorithms, large RSA exponents and skipped form fields cost more time than the budgets counted (tests in `SignatureWorkTests` and `FormFieldWalkTests`). One low point of that review is open; it is the next item. The corrections were not read by an independent party.
- [ ] PDF validation: the bound for certificate revocation lists in a CMS structure (low). Effort: S.
- [ ] PDF validation: which entries of a signature dictionary are authenticated, in the result type and in its documentation. Effort: S.
- [ ] PDF validation: SHAKE256 and a SHA-3 message imprint are not on the lists of accepted algorithms (Ed448, SLH-DSA-SHAKE). Test, then decide. Effort: S.
- [ ] PDF validation: say in the documentation of `PdfValidationOptions` what trust in a time-stamp authority covers, and that revocation is not checked by default. Effort: S.
- [ ] PDF validation: check both validators against `draft-ietf-lamps-cms-euf-cma-signeddata`. Effort: S.
- [ ] Time-stamp clients: the same key-usage check and the same reading of a damaged token in both clients. Effort: S.
- [ ] Time-stamp clients: the synchronous transport (it can end up to two seconds after its limit) and redirects. Effort: M.
- [ ] PDF signing: a bound for non-seekable input that is spooled to a temporary file. Effort: S.
- [ ] `MlKemEnvelopedCms.Decrypt`: several recipient entries for one certificate. Effort: S.
- [ ] HSS/LMS: validation of the private state that the caller gives. Effort: M.
- [ ] `CompositeMlKemEncapsulation`: check of the algorithm parameter. Effort: S.
- [ ] Password hashers: the ranges that `Verify` accepts, and `NeedsRehash`. Effort: M.
- [ ] Key derivation functions: one exception type for an output length above the maximum. Effort: S.
- [ ] Key material, level 2: a holder that is locked in memory and kept out of dumps, behind `ISecret`, with the pinned buffer as the fallback. Stage 1 (`ProtectedSecret`) is in work on branch `cra-file` since 2027-01-01; its system calls brought the first `unsafe` code into the library, in two files (`AGENTS.md`). Since 2027-01-02 a user takes `SecretVault`, and `ProtectedSecret` is internal. Plan, measurements and the stages that are not started: `docs/protected-secret-plan.md`. Effort: M.
- [ ] Key material, level 3: signers and decryptors that hold a key handle (key store of the operating system, hardware module) and no key bytes. Effort: L.
- [ ] `MicrosoftHpke.Open` and `BouncyCastleRandom.Fill`: exception type and size limit. Effort: S.
- [ ] Build: nullable reference types, SourceLink, deterministic build, lock file. Effort: M.

Guidance that changed after 11.2.0 was released (read on 2027-01-01; not acted on):

- NIST, page "Transition to post-quantum cryptography standards" of 2026-12-30: elliptic curves below 384 bits (P-256, Ed25519) are deprecated now and disallowed after 2027-12-31, except to verify and to read what is already protected; RSA and the larger curves are deprecated after 2028 and disallowed after 2032. The library offers Ed25519, X25519 and P-256 (alone and as the classical half of the hybrid schemes), and the PDF signer accepts such certificates. To decide: a P-384 option for the hybrid schemes, ML-DSA for PDF signatures (RFC 9882), and a statement on the classes concerned.
- Bouncy Castle C# has CVE records published on 2026-10-02 for versions before 2.7.0, which is the pinned version (the research of 2027-01-01 counted 21; CVE-2026-103600, recursion in the ASN.1 parser, and CVE-2026-103603, memory in the HSS/LMS code, were read again in the CVE database). The research did not find them in the GitHub advisory database; if that is so, NuGet audit does not warn a consumer who resolves an earlier version. The package of this library requires 2.7.0 or later.

## Findings of the security review before 11.3.0 (2027-01-02)

Source: the hostile-input pass of the review before the release (`compliance/cra/registers/security-reviews.md`, review 1), on commit `17ebb19`, run on Windows. Three findings were graded medium and three low. No finding gave a forged "valid", a crash, an exception type that is not documented, or a request to the network. Register entries: HEIM-2027-004 and HEIM-2027-005.

Done in 11.3.0 (owner's instruction of 2027-01-02). The common cause of the first three: the library gave a public key from outside to Bouncy Castle before it looked at the type and the size of the key, and Bouncy Castle checks a key with arithmetic whose time grows with the cube of the size.

- [x] Finding 1 (medium; in code of this branch only, so in no released version): `BouncyCastleTimestampClient` verifies the token since 11.3.0, and a token whose certificate had a DSA key with primes of 16 384 bits cost 4.5 seconds for one answer of 5 KB, after the deadline of the request. Both clients apply `PublicKeyBounds` before they verify.
- [x] Finding 2 (medium, HEIM-2027-004): a ciphertext for `HybridDecryptor` or `PqcEnvelopedCryptoService` whose classical encapsulation was a DSA or Diffie-Hellman key of that size cost 4.4 seconds (a genuine ciphertext: 3 milliseconds). `HybridKeyAgreement.Agree` reads the algorithm identifier first and decodes only a key of the recipient's type.
- [x] Finding 3 (medium, HEIM-2027-005): a PDF signature whose certificate had an RSA or DSA key of 16 384 bits cost `BouncyCastlePdfSignatureValidator` 4 to 9 seconds, and the rule for accepted keys came after the signature check. Both validators apply `PublicKeyBounds` to the signer and to the authority of a time stamp before they verify.
- [x] Finding 4 (low): neither validator required the CMS content type `id-data`. The shared validator requires it of the field and of the signed attribute.

The review of these fixes (2027-01-02, by reading; it ran the build and the tests of the PDF and hybrid areas) gave nine points. Done in the same change:

- [x] A signature that carries content of its own is refused. The review suspected, and a test then showed, that `MicrosoftPdfSignatureValidator` of 11.2.0 accepted a signature of the signer over a longer message that ends with the bytes of a document (the platform digests the carried content and then the document). Register entry HEIM-2027-006; the review called it critical if confirmed, and the owner has not rated it.
- [x] An EC key passes `PublicKeyBounds` only when it names its curve. The time that a key with a curve of its own costs was not measured.
- [x] `BuildChain` applies `PublicKeyBounds` to the certificate and to each certificate of the document before the chain engine gets it.
- [x] The check in `HybridKeyAgreement.Agree` refused a ciphertext for a recipient key under a GOST R 34.10 identifier, which 11.2.0 read (a test showed it). An EC recipient now reads the three GOST identifiers too; `Tests/Pqc/HybridGostKeyTests.cs` keeps it.
- [x] A signature with signed attributes and without a `content-type` attribute is refused (the platform verified it).
- [x] Texts: the reason in the message for a DSA generator or public value that is longer than the prime, what `CHANGELOG.md` says of the result for the key of an authority, the remarks of `PdfLimits` and of `AllowWeakAlgorithms`.

Mutations on Windows, `net11.0`: 39 were tried, each one check of these fixes taken out or weakened. 38 made a test fail. One did not: a certificate of the document that the bound refuses goes to the chain engine. A test of that needs a clock, or a genuine signature of a key above the bound, and has neither.

Not done for these fixes: the attacker's pass that the rule for code that reads data from outside asks for. The agent for it did not return a result, and the review by reading above took its place.

What stays after these fixes: the largest RSA key that passes (8192 bits) costs Bouncy Castle about half a second. The keys of one document have a limit together since the first item of the list above was done: 108 keys of 4096 bits or 13 of 8192 bits, about 8 seconds with Bouncy Castle and less than 0.1 seconds with the platform class.

A later review of the PDF parser (2027-01-02), register entry HEIM-2027-007, done in 11.3.0 on the owner's order of that day:

- [x] The parser had a limit for one object and none for a document, so small files cost much processor time and memory. `PdfReadBudget` counts the bytes that are read, the bytes that are decoded and the dictionary entries of a whole document (commit `df0be49`; tests: `PdfReadBudgetTests`). The review of that correction found four more ways, which are corrected in the same commit. The work for the signatures is the first item of the list above.
- [x] A signed document longer than 2 GB got wrong offsets and no error. It is refused before the first byte is written.

To do. Not started; each needs the owner's go-ahead. Named by subject only.

- [ ] PDF validation: the two validators give different answers for some damaged files (finding 5, low). Effort: M.
- [ ] Time-stamp clients: the same reading of a damaged token in both clients (finding 6, low; it is the seventh item of the list above).
- [ ] Signers and key encapsulation: the public key that the caller gives goes to the decoder of Bouncy Castle without a check of its type (the review named these places and did not run them). Their exception types are pinned by tests, so a check changes what a caller sees. Effort: S.
- [ ] Hybrid decryption: the parameters of an EC key in the classical encapsulation (the review of the fixes named it and did not run it). A test pins that such a key is read today, and a recipient key of that form makes ciphertexts of that form, so a check needs a decision on earlier ciphertexts. Effort: S.
- [ ] PDF validation and time-stamp clients: the two stacks apply the key bound at different points of their checks, so an input with two defects gets the same verdict with another message (part of finding 5).

## Queued after stages 1 and 2 (each needs its own go-ahead)

- AAD and a versioned wire format in the AEAD interfaces. This changes public interfaces, so it is a major version (12.0) and needs a design decision first.
- X-Wing (ML-KEM-768 + X25519) as a ciphertext-bound hybrid combiner, context strings for ML-DSA and SLH-DSA, and ciphertext binding plus expected-AAD in the enveloped service. Binding of the key to both encapsulations is done in 11.2.0 for `HybridEncryptor`/`HybridDecryptor` and `PqcEnvelopedCryptoService` (commits `886797c` and `d00ce82`, see the section above); the rest of this item stays queued.
- PDF: signing through a digest callback (HSM, KMS), PAdES-B-LT, DocMDP and FieldMDP evaluation, resource limits in one public options type (the document size limit is done in 11.2.0, see above; the other limits stay internal), streaming validation.
- Test vectors: NIST ACVP for ML-KEM, ML-DSA and SLH-DSA, RFC 9106 for Argon2id, RFC and Wycheproof vectors for the AEAD pairs, and a fuzz harness for the PDF parser.

## Separate from code (the owner's decisions)

- Branch protection on `master`, the default `GITHUB_TOKEN` permission (currently write), and what to do with the other project's agents tracked in `.claude/`.
- Workflow hardening I can do on request: explicit `permissions`, a safer publish workflow, actions pinned by SHA, `dependabot.yml`, `SECURITY.md`.

## Open points to confirm

- Decided on 2026-12-22: the stricter `IsValid` and the weak-algorithm default ship as 11.2.0, not as a patch release.
- Should the EmailFpe host-case normalisation stay opt-in (compatible with stored data)?
