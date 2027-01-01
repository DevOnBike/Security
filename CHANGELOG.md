# Changelog

Changes of the NuGet package `DevOnBike.Heimdall` that a caller can see. The newest version is first.
Only the 11.x line is supported ([SECURITY.md](SECURITY.md)).

## 11.2.1

No change that a caller can see: no default, format, exception type or public member changed.

### Packaging

- The build of the library now runs five compiler rules of this repository (`Sources/Analyzers`): `async void`, a
  thread that blocks on a task, an interpolated string that depends on the culture of the machine, a new exception
  without the caught one, and `default` that is not `null` in a nullable value type. Each is a build error. They
  reported nothing in the code of 11.2.0. The rules are build-time tooling: the package has the same files and the
  same dependencies as 11.2.0.

## 11.2.0

### Read before you update

These changes can turn a result that was "valid" into "not valid", or make data unreadable for an older version.

- **PDF validation checks the certificate chain by default.** `PdfValidationOptions.ValidateCertificateChain` is now
  `true`. A signature whose certificate does not chain to `TrustedCertificates` (or to the trust store of the
  operating system) is not valid; a self-signed signer is not valid unless it is listed there. To check integrity
  only, as before, set `ValidateCertificateChain = false`.
- **`IsValid` of a PDF signature is strict.** It is `false` when bytes follow the last signature that no signature
  covers (`AllowDataAfterLastSignature` is the opt-out), when the signature uses SHA-1, MD5 or an RSA key below
  2048 bits (`AllowWeakAlgorithms`), when the certificate does not allow document signing
  (`AllowAnyCertificatePurpose`), and when the padding after the DER in `/Contents` is not zero.
- **PDF validation refuses a large document.** A document larger than `PdfValidationOptions.MaxDocumentLength`
  (256 MiB by default) raises `FormatException`, from an array, a stream or a path.
- **The key of the hybrid schemes is bound to the encapsulations.** This applies to `HybridEncryptor` /
  `HybridDecryptor` and to `PqcEnvelopedCryptoService`. A ciphertext written by 11.2.0 **cannot be read by an
  earlier version**: update every reader before the first writer. A ciphertext written by an earlier version is
  still read (one second attempt with the earlier key derivation). When no earlier ciphertext is left, refuse them
  with the constructor argument `acceptLegacyKeyDerivation: false`.
- **A ciphertext with a changed ephemeral key no longer decrypts.** Before, a re-encoded or negated ephemeral key,
  or an X25519 key with the top bit set, gave the same data. For earlier ciphertexts this is still so until
  `acceptLegacyKeyDerivation` is `false`.
- **Exception types changed.**
  - Hybrid decryption: whatever is wrong with the ephemeral key of a ciphertext is a `CryptographicException`
    (before: `ArgumentException`, `InvalidOperationException`, `InvalidCastException`, `IndexOutOfRangeException`,
    `NotSupportedException` or `NullReferenceException`).
  - ChaCha20-Poly1305 and XChaCha20-Poly1305: a payload shorter than nonce and tag is an `ArgumentException`.
  - PDF: malformed input ends in `FormatException` (or the documented `NotSupportedException`).
- **Subclasses of `PqcEnvelopedCryptoService`.** New envelopes derive their key with the new
  `DeriveKey(byte[], byte[])`. `DeriveKey(byte[])` is marked obsolete: it only reads earlier envelopes, and an
  override of it alone no longer changes the key of new envelopes. A subclass that overrides
  `CreateKeyWrappingKeyForDecryption` must return the bound key, and must also override the new
  `CreateLegacyKeyWrappingKeyForDecryption` if it recovers the secrets in its own way.
- **Password records.** `Verify` of both password hashers rejects a record whose hash or salt is longer than the
  cap, and the Argon2id hasher derives its accepted range from the configured parameters. Records made with the
  default options are not affected.

### Security

- PDF parser and validator (register entry HEIM-2026-001): nesting limit, decompression budget, checked offsets
  and lengths, counts checked against the data, no repeated parsing of one object, a cap on the signatures that are
  validated and on the certificates given to chain building (50), a trailer `/Size` that cannot make the signer
  overwrite objects.
- PDF validation does not contact the network for a document: certificate downloads and revocation checking are
  off unless the caller turns them on (`AllowCertificateDownloads`, `RevocationMode`).
- PDF signing: temporary files are created for the owner only on Unix; signing in place keeps the file mode.
- Password hashers and `EmailFpe` (register entry HEIM-2026-002): length caps and option validation; `EmailFpe`
  splits at the last `@`, so every output of the cipher can be decrypted.
- Hybrid encryption: see "Read before you update".
- `BouncyCastleHkdfKeyDerivationFunction` wipes its copy of the input key material.

### Added

- `PdfValidationOptions.MaxDocumentLength`, `AllowCertificateDownloads`, `UrlRetrievalTimeout`,
  `AllowWeakAlgorithms`, `AllowAnyCertificatePurpose`, `AllowDataAfterLastSignature`,
  `RequireWholeDocumentCoverage`.
- `EmailFpe(ISecret key, bool normalizeHostCase)`.
- `HybridDecryptor(IKeyDecapsulator, bool acceptLegacyKeyDerivation)` and the matching constructor of
  `PqcEnvelopedCryptoService`.
- Documentation comments on the public interfaces, base classes and contract types: formats, exception types,
  limits and conditions of secure use.

### Packaging

- The Microsoft packages have one version for each target framework, so a .NET 10 application does not get the
  11.x line of `Microsoft.AspNetCore.DataProtection`, `Microsoft.Extensions.Options` and
  `System.Security.Cryptography.Pkcs`.

### Known limits

- The recipient's public keys are not part of the hybrid key binding.
- Open work is listed in [docs/hardening-plan.md](docs/hardening-plan.md).

## 11.1.0 and earlier

No changelog was kept. See the commit history and the release pages of the repository.
