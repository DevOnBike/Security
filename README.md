# Heimdall

[![codecov](https://codecov.io/gh/DevOnBike/Security/branch/master/graph/badge.svg)](https://codecov.io/gh/DevOnBike/Security)

All-around security building blocks, ready to be used in your project. Targets **.NET 10 and .NET 11**.

## Features

### Authenticated encryption (AEAD)
- **ChaCha20-Poly1305** (RFC 8439) — pure .NET and Bouncy Castle implementations, interchangeable (`IChaCha20Poly1305`).
- **XChaCha20-Poly1305** (192-bit nonce, draft-irtf-cfrg-xchacha) — pure .NET and Bouncy Castle implementations, interchangeable (`IXChaCha20Poly1305`). The HChaCha20 subkey derivation is pinned to the IETF test vectors by unit tests.

> **Nonce guidance:** ChaCha20-Poly1305 uses a random 96-bit nonce per message — do not protect more than ~2³² messages with a single key. For high-volume or long-lived keys use XChaCha20-Poly1305, whose 192-bit nonce is safe for random generation.

### Format-preserving encryption (FPE)
- **FF1** (NIST SP 800-38G, via Bouncy Castle): credit card numbers (`CreditCardFpe`), e-mail local parts (`EmailFpe`: letters, digits, `.`, `-`, `_`, at least 4 characters; the address is split at the last `@`, so every ciphertext can be decrypted; display names, quoted strings and `+` tags are rejected; the host is the tweak, with opt-in `normalizeHostCase`). FF1 is not authenticated: `Decrypt` returns something for any input.

### Symmetric encryption
- **AES-256-GCM** (NIST SP 800-38D) — `MicrosoftAesGcm` / `BouncyCastleAesGcm` behind `IAesGcm`, same nonce + tag + ciphertext layout as the ChaCha20 contracts, byte-compatible with each other.
- **Streaming AEAD** (`IStreamingAead`) — `MicrosoftStreamingAesGcm` / `BouncyCastleStreamingAesGcm`: authenticated encryption over `Stream`s of any length in 64 KiB chunks with constant memory (STREAM-style construction as in Tink/age: HKDF per-stream subkey, counter + final-chunk flag in the nonce), so truncation, reordering and chunk removal are detected. Both implementations share the wire format.
- **AES-256-GCM-SIV** (RFC 8452) — `BouncyCastleAesGcmSiv` behind `IAesGcmSiv`: nonce-misuse-resistant AEAD, pinned to the RFC 8452 test vectors. Use it where nonce uniqueness cannot be guaranteed.
- **Ascon-AEAD128** (NIST SP 800-232, the 2025 lightweight-cryptography standard) — `BouncyCastleAsconAead128` behind `IAsconAead128`, for constrained/IoT scenarios.
- **AES Key Wrap with Padding** (RFC 5649, NIST SP 800-38F) — `BouncyCastleAesKeyWrap` (all targets) and `MicrosoftAesKeyWrap` (.NET 11 native), verified against the RFC test vectors and interoperable with each other.

### Hashing
- Digest hashers: SHA2-256, SHA3-256 (pure .NET and Bouncy Castle, with a platform facade) and Ascon-Hash256 (NIST SP 800-232, `BouncyCastleAsconHash256`) behind `IHasher`.
- Password hashing — in OWASP preference order:
  - **Argon2id** (`Argon2idPasswordHasher`, the recommended hasher): RFC 9106 via Bouncy Castle, OWASP defaults (m = 19 MiB, t = 2, p = 1), standard PHC string format, verification bounded against parameter downgrade and memory/CPU-exhaustion DoS (the upper bounds follow the configured cost: four times `MemoryKb`/`Iterations`/`Parallelism`, but at least 256 MiB, 8 passes and 8 lanes, unless set explicitly; salt and hash length are capped; a configuration whose own hashes would not verify is rejected by the constructor).
  - **PBKDF2** (`Pbkdf2PasswordHasher`, for FIPS-140 contexts): 600 000 iterations of HMAC-SHA256, 32-byte random salt, standard PHC string format (`$pbkdf2-sha256$i=...$...$...`; legacy `iterations;salt;hash` records still verify), verification hardened the same way (salt and hash length capped, strict number parsing, options validated in the constructor). `Verify` returns `false` for a wrong password or a malformed record and lets real failures such as `OutOfMemoryException` propagate.

### Post-quantum cryptography
- **ML-KEM** (FIPS 203) key encapsulation — .NET and Bouncy Castle generators.
- **ML-DSA** (FIPS 204) signatures — pure ML-DSA-87 by default.
- **SLH-DSA** (FIPS 205) stateless hash-based signatures — `SlhDsaKeysGenerator` / `SlhDsaSigner`.
- **X25519** (RFC 7748) key pair generation for the classical side of hybrid schemes.
- **Ed25519** (RFC 8032 / FIPS 186-5 EdDSA) — `Ed25519KeysGenerator` / `Ed25519Signer` behind `ISigner`, pinned to the RFC 8032 test vectors. The classical signing counterpart of X25519 (NIST IR 8547: prefer ML-DSA for new long-lived systems).
- **HSS/LMS** (NIST SP 800-208, RFC 8554) stateful hash-based signatures — `HssKeysGenerator` / `HssSigner` behind `IStatefulSigner`, which makes the state contract explicit: every signature returns an updated private key that MUST replace the stored one. Intended for firmware/code signing.
- Hybrid (ephemeral-static ECDH + ML-KEM, combined per SP 800-56C Rev. 2) enveloped encryption service.
- Generic hybrid encryptor/decryptor (`HybridEncryptor` / `HybridDecryptor`): recipient's EC **or** X25519 key + any KEM (ML-KEM by default), HKDF-SHA256 combiner, AES-256-GCM payload.

  **Changed in 11.2.0: the key of both hybrid schemes is bound to the encapsulations.** Before, a ciphertext whose ephemeral key was re-encoded (or negated, or an X25519 key with the top bit set) still decrypted, so one message had several valid ciphertexts. Consequences: a ciphertext written by 11.2.0 or later **cannot be read by an earlier version** (update the readers before the writers); a ciphertext written by an earlier version is still read, by a second attempt with the earlier derivation. When no earlier ciphertext is left, refuse them with `new HybridDecryptor(decapsulator, acceptLegacyKeyDerivation: false)` and the matching constructor of `PqcEnvelopedCryptoService`. The recipient's public keys are not part of the binding. A malformed ephemeral key in a ciphertext raises `CryptographicException`. If you subclass `PqcEnvelopedCryptoService`: new envelopes derive their key with the new `DeriveKey(byte[], byte[])`, so an override of `DeriveKey(byte[])` alone no longer changes it (the compiler warns: that overload is marked obsolete); override both, and override `CreateLegacyKeyWrappingKeyForDecryption` together with `CreateKeyWrappingKeyForDecryption`.
- **Composite ML-KEM** (draft-ietf-lamps-pq-composite-kem) via .NET 11 `CompositeMLKem` (experimental, `SYSLIB5006`): one key pair, one ciphertext, ML-KEM-768 + ECDH P-256 by default.
- **HPKE** (RFC 9180) via .NET 11 `Hpke` (experimental, `SYSLIB5009`): `MicrosoftHpke` behind `IHpke`, defaults to the post-quantum hybrid suite ML-KEM-768 + P-256 (platform support varies; check `Hpke.IsSupported`).
- **CMS EnvelopedData with ML-KEM recipients** (RFC 9629 KEMRecipientInfo) — `MlKemEnvelopedCms` behind `ICmsEnvelope` (.NET 11, experimental; the KEM recipient path currently works on non-Windows platforms only).

### Key derivation
- **SP 800-108** HMAC counter KDF (`Sp800108HmacCounterKeyDerivationFunction`).
- **HKDF** (RFC 5869) — `MicrosoftHkdfKeyDerivationFunction` / `BouncyCastleHkdfKeyDerivationFunction`, both pinned to the RFC test vectors and byte-compatible.

### PDF signing
- **Digital signatures for PDF** (PAdES-B-B style, `adbe.pkcs7.detached`) behind `IPdfSigner` — `MicrosoftPdfSigner` (platform `SignedCms`, works with non-exportable and hardware-backed keys) and `BouncyCastlePdfSigner`, producing structurally identical documents. The signature is appended as an incremental update (the original bytes are never modified) with an invisible signature field, a `signingCertificateV2` attribute and no CMS signing-time (the time is stored in `/M`). RSA and ECDSA certificates, SHA-256/384/512.
- Takes a path, a `Stream` or a `byte[]` and returns the signed PDF; signing in place is safe (written to a temporary file first). The stream and path overloads **do not load the document into memory** (it is copied and hashed in 64 KB chunks; only the xref and a few objects are read), so large files can be signed; limits: 2 GB per document, and a non-seekable input is spooled to a temporary file first. Validation still reads the whole document. Tested against documents produced by [QuestPDF](https://www.questpdf.com) (plain, PDF/A, PDF/UA, qpdf-processed and linearized).
- **Scope:** unencrypted documents with a classic cross-reference table, a cross-reference stream (PDF 1.5+), object streams or a hybrid-reference file. The update is written in the same form the document already uses. Documents that already have form fields or signatures can be signed again (each signature gets the next free `SignatureN` field; earlier signatures stay valid). Encrypted files and documents certified with DocMDP level 1 are rejected with `NotSupportedException` instead of being signed incorrectly. Signing must be the **last** step: any later rewrite invalidates the signature. Not yet supported: long-term validation (PAdES-B-LT).

```csharp
var signer = new MicrosoftPdfSigner(); // or new BouncyCastlePdfSigner()

signer.Sign("report.pdf", "report.signed.pdf", new PdfSigningOptions
{
    Certificate = certificate,                 // X509Certificate2 with a private key, or its public part and PrivateKey
    AdditionalCertificates = intermediates,    // optional chain embedded for offline validation
    Reason = "Approved",
    Location = "Warsaw",
    Format = PdfSignatureFormat.CadesDetached,                                  // optional
    TimestampClient = new MicrosoftTimestampClient(new Uri("https://tsa.example/")) // optional
});
```

- **A key from a PFX file:** `IPfxReader` (`MicrosoftPfxReader`, `BouncyCastlePfxReader`) reads the file with its password and puts the private key into a `SecretVault`; a search of full dumps after the read did not find the key (RSA and EC, Windows and Linux).
- **A key from a vault:** `PdfSigningOptions.PrivateKey` takes the private key as `ISecret` (PKCS#8), for example a `SealedSecret`, so the application does not keep a readable key between two signatures. What a dump still shows after a signature depends on the system: nothing of an RSA key with `MicrosoftPdfSigner` on Windows, and copies of OpenSSL on Linux without a setting of glibc (the measurements: [two PDF keys in a console application](Sources/Main/Primitives/README.md#two-pdf-keys-in-a-console-application)).
- **Visible signature:** set `PdfSigningOptions.Appearance` (`PdfSignatureAppearance`: page, rectangle in points, optional text, font size, border) to draw a box with who/when/why. The text uses the standard font Helvetica, so Central European letters are folded to their base letter (`ł` → `l`) and the appearance is not PDF/A-conformant; the signature itself is unaffected. Invisible by default.
- **Timestamps (PAdES-B-T):** set `PdfSigningOptions.TimestampClient` to an RFC 3161 client — `MicrosoftTimestampClient` or `BouncyCastleTimestampClient` (both send the same request over HTTP; credentials/proxy are configured on the `HttpClient` you pass) — and the signature is stamped by the authority. `Format = PdfSignatureFormat.CadesDetached` writes `ETSI.CAdES.detached`, the sub-filter PAdES asks for. The token enlarges the signature: raise `SignatureSize` if it does not fit.
- **Validation** behind `IPdfSignatureValidator` (`MicrosoftPdfSignatureValidator`, `BouncyCastlePdfSignatureValidator`; both give the same verdicts): checks every signature of a document — signed bytes vs. signature, the `signingCertificate(V2)` binding, whether the signature covers the whole file, and the certificate chain.

```csharp
var validator = new MicrosoftPdfSignatureValidator();

foreach (var signature in validator.Validate("report.signed.pdf", new PdfValidationOptions
{
    TrustedCertificates = trustedRoots,       // empty = operating system trust store
    MaxDocumentLength = 20 * 1024 * 1024      // default 256 MiB; the document is held in memory
}))
{
    Console.WriteLine($"{signature.FieldName}: valid={signature.IsValid}, whole document={signature.CoversWholeDocument}, signer={signature.SignerCertificate?.Subject}");
}
```

  **Changed in 11.2.0: the certificate chain is checked by default.** `ValidateCertificateChain` is now on unless you turn it off, so a signature whose certificate does not chain to `TrustedCertificates` (or, when that is empty, to the operating system's trust store) has `IsValid == false`; a self-signed certificate is rejected unless you list it in `TrustedCertificates`. Before 11.2.0 the default checked integrity only, and a signature made with any certificate was reported as valid. To get the old behaviour, set `ValidateCertificateChain = false`: `IsValid` then says that the signed bytes are unchanged, and nothing about who signed. Revocation is still not checked unless you set `RevocationMode`.

  **New in 11.2.0: `MaxDocumentLength`.** A document larger than this (256 MiB by default) raises `MalformedPdfException` (a `FormatException`), also when it comes from a stream that does not tell its length. Set it to the largest document your application expects.

  `IsValid` is strict since 11.2.0: it is `false` when bytes follow the last signature that no signature covers (the classic "incremental save" attack: the signature is still genuine, but the document is no longer what was signed). A later signature only counts as covering the tail when it is itself valid (so with `ValidateCertificateChain` an attacker's throw-away certificate does not help); with chain validation turned off anybody can sign, so then use `RequireWholeDocumentCoverage` when it matters. What a signed later revision *changed* is not analysed (DocMDP/FieldMDP: planned). PAdES-LT/LTA files, whose validation data follows the signature, need `AllowDataAfterLastSignature`; `CoversWholeDocument` still tells you per signature what it covers, and `PdfValidationOptions.RequireWholeDocumentCoverage` demands that every signature covers the whole file. A signature is also rejected when it uses SHA-1/MD5, an RSA key below 2048 bits or an EC key below 224 bits (`AllowWeakAlgorithms`), when its key would cost the reader much work or is of a type that is not verified (since 11.3.0, with every option: RSA above 8192 bits or with a public exponent above 256 bits, DSA above 3072 bits, an EC key that does not name its curve), when the CMS is not over `id-data` or carries content of its own (since 11.3.0), when the signer certificate may not be used for signing documents (key usage / extended key usage; `AllowAnyCertificatePurpose`), when `/ETSI.CAdES.detached` lacks `signingCertificate(V2)`, or when the `/Contents` has data after the CMS. Chain building never downloads certificates unless `AllowCertificateDownloads` is set (no outbound requests triggered by a document). DocMDP/FieldMDP permissions and revocation data embedded in the file (LTV) are not evaluated.
- **Hostile files:** both the signer and the validator treat the document as untrusted. Nesting depth, decoded stream size (64 MB each, 128 MB per document), cross-reference size, object count and signature count are bounded; anything beyond that, and any malformed structure, raises `MalformedPdfException`, which is a `FormatException` (encrypted/certified documents: `UnsupportedPdfException`, which is a `NotSupportedException`). Temporary files created on Unix are owner-only (`0600`), and signing in place keeps the mode of the original.

### Time
- `IClock` with one property, `Now`, and its implementation `SystemClock`. PDF signing and validation take it in their options (`Clock`), so a test decides which moment "now" is.

### Randomization
- `IRandom` abstraction with a recommended default (`DefaultRandom`, wrapping `RandomNumberGenerator`) and a Bouncy Castle SP 800-90A CTR-DRBG alternative.

### Key material in memory
- **`SecretVault`** — any number of secrets in the memory of the process, so that a dump between two uses does not hold them. Each secret is encrypted; the one master key is in memory pages without access between two uses.

  ```csharp
  using var vault = SecretVault.Create();          // once, for the application

  using SealedSecret key = vault.Seal(keyBytes);   // encrypts a copy; wipe keyBytes after it
  using SealedSecret fresh = vault.SealRandom(32); // or a new random key

  byte[] box = aes.Encrypt(key, data);             // every cipher takes it as a key (ISecret), ISigner as a private key

  using var open = key.Open();                     // or read the bytes; the end of the using wipes them
  byte[] tag = HMACSHA256.HashData(open.Span, message);
  ```

  `Create()` throws where the system cannot keep the master key out of a dump. It does not protect a secret during a use, and it does not stop code that runs in the process, a debugger or an administrator; on Windows and macOS the master key has no memory lock by default. Read the limits in the guide below.
- `SafeByteArray` / `SafeByteSpan` — buffers for a key inside one operation, zeroed on dispose. `SafeByteSpan` is stack memory (a small constant size, no `await`, no allocation); `SafeByteArray` is an array that never moves (a size from run time, `async` methods, an API that takes `byte[]`). The two side by side: [SafeByteSpan or SafeByteArray](Sources/Main/Primitives/README.md#safebytespan-or-safebytearray).

All of them are in the namespace `DevOnBike.Heimdall.Primitives`. Problem, architecture, examples and limits of each: [Sources/Main/Primitives/README.md](Sources/Main/Primitives/README.md), with [two secrets in an ASP.NET Core application](Sources/Main/Primitives/README.md#two-secrets-in-an-aspnet-core-application) from its start to its stop, and [an API key for another system](Sources/Main/Primitives/README.md#an-api-key-for-another-system) that a dump between two requests does not show.

## Native AOT

The library was published with Native AOT on 2027-01-02, by hand; no CI job does this. What was measured, with .NET SDK 11.0.101 on `linux-musl-x64` and `win-x64`, for `net10.0` and `net11.0`:

- The compiler reported no trim warning and no AOT warning for the library, for Bouncy Castle or for the Microsoft packages, with the whole library as a root of the compilation. A control with a reflection call did produce the warnings.
- One program with 115 checks (113 on `net10.0`), at least one for each area of the library, gave the same output as its JIT build on both systems.
- The trim and AOT analyzers of the SDK report nothing for the library's own code. They were turned on for that check only: the project does not set `IsAotCompatible`, so a later change is not checked by the build.

Not run: macOS, Linux with the GNU C library, Arm64, and the test suite itself as an AOT program. The program ran on the state of the branch before the last four fixes of 11.3.0 (key bounds and content type in PDF validation, the ephemeral key of the hybrid schemes); the analyzers ran on the final state.

One limit showed in that run, with and without AOT: with `InvariantGlobalization`, which AOT programs often use, the text of a visible PDF signature loses each letter that has a mark ("ż" becomes "?"), because the text is folded with Unicode normalization. The signature stays valid.

## Build & test

```bash
dotnet build Security.sln
dotnet test Tests/Tests.csproj
```

Package versions are managed centrally in `Directory.Packages.props`.

## Security

Found a vulnerability? Report it privately: see [SECURITY.md](SECURITY.md) for the contact and the disclosure
policy. Please do not open a public issue for it.

Security fixes: the 11.x line until December 2031, in its latest version. The 10.x and 0.0.x lines are not
supported: move to 11.2.0 or later, which also runs on .NET 10. What changes with a version is in [CHANGELOG.md](CHANGELOG.md). Details: [SECURITY.md](SECURITY.md), section
"Supported versions".

### Conditions of secure use

The library gives building blocks; these points are the caller's part. The full list, with the reasoning, is in
[compliance/cra/05-user-information.md](compliance/cra/05-user-information.md), item 5.

- **Show before you sign.** The PDF signer signs the bytes it is given and shows nothing. Show the document to the
  person before they sign it.
- **Say whom you trust.** PDF validation checks the certificate chain by default. Give your own trust anchors in
  `TrustedCertificates` when the operating system's store is not what you mean, and set `RevocationMode` when a
  revoked certificate must be rejected.
- **Limit document size.** Validation holds the document in memory. Set `PdfValidationOptions.MaxDocumentLength`
  to the largest document you expect (default 256 MiB).
- **One key, one purpose.** The AEAD interfaces take no associated data, so a ciphertext is not bound to where it
  is used. Use a separate key for each field, record type or tenant (derive them with `IKeyDerivationFunction`).
- **Discard streaming output after a failure.** `IStreamingAead.Decrypt` writes plaintext as it verifies each chunk,
  and a cut stream is found only at its end. If it throws, discard everything it wrote.
- **Time-stamping.** The time-stamp clients accept `http` addresses and do not check who the authority is while
  signing. Use an `https` address of an authority you trust; the token is checked when the document is validated.
- **Stateful signatures (HSS/LMS).** Store `UpdatedPrivateKey` durably before the signature leaves the system, and
  never restore such a key from a backup.
