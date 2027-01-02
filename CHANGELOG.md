# Changelog

Changes of the NuGet package `DevOnBike.Heimdall` that a caller can see. The newest version is first.
Only the 11.x line is supported ([SECURITY.md](SECURITY.md)).

## 11.3.0

Security fixes for eight findings of a review of the released 11.2.0 (register entries HEIM-2027-001 to
HEIM-2027-003 in `compliance/cra/registers/vulnerabilities.md`), and for four findings of the review before this
release with what the review of those fixes found (HEIM-2027-004 to HEIM-2027-006, and the PDF entry on the content
type under "Security", which has no register entry). No data format changed: 11.3.0 reads what 11.2.0
wrote, and 11.2.0 reads what 11.3.0 writes. The version is a minor one because it also adds public classes:
`ProtectedSecret`, and `SecretVault` with `SealedSecret` (under "Added"). No version 11.2.1 exists.

### Read before you update

These changes can turn a call that worked into an exception, or a result that was "valid" into "not valid". The
first one stops a build, and the second one can.

- **`SafeByteArray` and `SafeByteSpan` have another namespace.** They moved from `DevOnBike.Heimdall` to
  `DevOnBike.Heimdall.Primitives` (owner's decision of 2027-01-02). Code that names one of them does not compile
  until it has `using DevOnBike.Heimdall.Primitives;`. An assembly that was compiled against 11.2.0 and uses one of
  them must be compiled again; without that the runtime does not find the type. Code that gives its keys as
  `ISecret` and does not name the two types needs no change.
- **The public API says where a value can be `null`.** The library is now compiled with nullable reference types,
  so its signatures carry that information for the first time. Nothing changes at run time. A caller whose project
  has `<Nullable>enable</Nullable>` can get new warnings, and a build that treats warnings as errors stops. Where
  to expect them: a property of a result that can be absent (`PdfSignatureInfo.SignerName`, `Reason`, `Location`,
  `SubFilter`, `SignerCertificate`, `Timestamp`; `PdfTimestampInfo.Certificate` and `Error`;
  `PqcEnvelopedEncryptedData.Aad`), and an implementation of `IPasswordHasher` of your own, because
  `Verify(string? password, string? storedHash)` now says that both can be `null` (the hashers of the library
  return `false` for them, as before). A parameter with the default `null` (`options`, `associatedData`, `info`,
  `httpClient`) is nullable and needs no change. The properties that every result has (`HybridCiphertext`,
  `PqcEnvelopedEncryptedData`, `StatefulSignatureResult`, `PdfSignatureInfo.FieldName`) are not nullable and are
  not `required`: the compiler does not ask a caller to set them, as before.
- **Streaming AES-GCM refuses a key shorter than 32 bytes.** `MicrosoftStreamingAesGcm` and
  `BouncyCastleStreamingAesGcm` raise `ArgumentException` for it, before they read or write anything. Before, a key
  of any length was accepted, also an empty one. 11.3.0 cannot read a stream that was written under a shorter key:
  decrypt it with 11.2.0 and encrypt it again under a key of 32 bytes or more.
- **FF1 refuses text longer than 256 characters.** `CreditCardFpe` raises `ArgumentException` above 256 digits
  (before: no limit). `EmailFpe` raises it above 256 characters before the `@` (before: 1024). To read a longer value
  that is already stored, use a subclass that overrides `MaxLength`.
- **PDF validation accepts a listed digest only.** A signature is not valid unless its digest is SHA-256, SHA-384,
  SHA-512, SHA3-256, SHA3-384 or SHA3-512. Before, only SHA-1, MD5, MD4 and MD2 under their usual identifiers were
  refused, so SHA-224 passed, and so did SHA-1 and MD5 written under another identifier.
  `AllowWeakAlgorithms` is still the opt-out. SHAKE256, which Ed448 and some SLH-DSA signatures use, is not on the
  list.
- **PDF validation accepts a listed key type only.** The key of the signer must be RSA (2048 bits or more, also
  under the RSASSA-PSS identifier), EC (224 bits or more), Ed25519, Ed448, ML-DSA or SLH-DSA. Before, the size rule
  was asked of RSA and EC keys only, so a key of another type passed, for example DSA with 1024 bits.
  `AllowWeakAlgorithms` is the opt-out.
- **PDF validation holds a time stamp to the same policy.** The digest of the token, the hash of its message
  imprint and the key of the authority must pass the two lists above (`AllowWeakAlgorithms` is the opt-out). The
  certificate of the authority must have time stamping as its one extended key usage (RFC 3161), and a token that
  states a time more than five minutes after the time of verification is not valid. Before, the two validators
  did not agree on these points.
- **PDF validation checks the time-stamp authority at the time of verification.** Before, it checked the authority's
  certificate at the time that the authority's own token states. A signature whose time-stamp authority certificate
  has expired is now not valid; to validate as of an earlier date, set `VerificationTime`. The new
  `PdfValidationOptions.TrustedTimestampCertificates` gives time-stamp authorities their own trust anchors.
- **The time-stamp clients stop after 30 seconds.** `MicrosoftTimestampClient` and `BouncyCastleTimestampClient` have
  a `RequestTimeout` for the request and the complete answer together. When it passes, they raise
  `TaskCanceledException` with a `TimeoutException` inside, which is what `HttpClient` raises for its own timeout.
  Before, an authority that sent headers and then no complete body blocked the call without limit. The synchronous
  method can end up to two seconds after the limit (the drain time of the HTTP handler); it refuses an answer that
  was complete only after the limit.
- **`BouncyCastleTimestampClient` refuses a token that it cannot verify.** The signature of the token must verify
  with the certificate inside the token, and the token must be CMS SignedData with a TSTInfo. Every failure of the
  parser is a `CryptographicException` (before, an `InvalidOperationException` of the parser could reach the caller).
- **PDF validation and the time-stamp clients refuse a large key, and a key of another type, before they verify.**
  This applies to the key of the signer of a document, to the key of the authority in a time-stamp token, and to both
  validators and both clients. Refused: an RSA key above 8192 bits or with a public exponent above 256 bits, a DSA
  key above 3072 bits (or with a second prime above 256 bits, or without its parameters), an EC key that does not
  name its curve (a certificate must name it, RFC 5480; a key can state the numbers of a curve of its own instead),
  and every key that is not RSA, EC, Ed25519, Ed448, ML-DSA, SLH-DSA or DSA. For the key of a signer the validators
  report `IntegrityValid = false` and the reason. For the key of an authority they report the time stamp as invalid
  (`Timestamp.IsValid = false` with the reason), so `IsValid` is false while `IntegrityValid` stays true. The
  clients raise `CryptographicException`. The chain of a certificate with such a key is not built
  (`CertificateChainValid = false`), and a certificate with such a key that the document carries is not given to
  the chain engine. `AllowWeakAlgorithms` does not turn this off: it is a bound on the work that a document can
  cause, not a judgement of strength. Before, the Bouncy Castle classes verified with any key that the library
  could decode.
- **PDF validation refuses a signature whose content type is not data.** The `eContentType` of the CMS structure and
  the signed `content-type` attribute must both be `id-data` (1.2.840.113549.1.7.1). Before, a genuine CMS signature
  of another kind over the same bytes (the content type of a time-stamp token, for example) was a valid signature of
  the document. A signature that has signed attributes and no `content-type` attribute among them is refused too
  (CMS requires the attribute; the platform did not ask for it). The signers of this library write `id-data`.
- **PDF validation refuses a signature that carries content of its own.** Both sub-filters that the validators read
  are detached signatures, and the signers of this library write no content into the CMS structure. Before, each
  validator accepted one kind of such a signature that the other refused (see "Security").
- **PDF validation refuses a signature whose structure does not say that it is signed data.** The content type of
  the outer `ContentInfo` must be `id-signedData` (1.2.840.113549.1.7.2). Before, `BouncyCastlePdfSignatureValidator`
  read the structure as signed data whatever that field said, and `MicrosoftPdfSignatureValidator` refused it. The
  signers of this library write `id-signedData`.
- **What a library says is one line in the text of a PDF error.** Where an entry of `PdfSignatureInfo.Errors` or
  `Timestamp.Error` holds the message of a CMS library or of the platform, it holds the first line of that message,
  at most 300 characters. Before, such a text could hold line breaks, and from Bouncy Castle a whole exception with
  its stack trace. The name of a sub-filter that is not supported is cut in the same way (a document can put control
  characters into that name), and so is the message of Bouncy Castle in the `CryptographicException` of
  `BouncyCastleTimestampClient`; the exception of the library is still its `InnerException`. Do not compare these
  texts; they are for a person.
- **Hybrid decryption reports a missing payload or wrapped key with `CryptographicException`, and a missing
  argument with `ArgumentNullException`.** `HybridDecryptor.Decrypt` for a ciphertext whose `Ciphertext` is `null`,
  and `PqcEnvelopedCryptoService.Decrypt` for an envelope whose `Encrypted` or `WrappedDek` is `null`, raised
  `NullReferenceException` (for the wrapped key the type is now `AuthenticationTagMismatchException`, as for a
  wrapped key of a wrong length). A ciphertext object, an envelope or a key that is `null` raised
  `NullReferenceException` too. The other missing fields keep their types: `CryptographicException` for the
  classical encapsulation, `ArgumentException` for a post-quantum encapsulation, a nonce or a tag.
  `HybridDecryptor` reads each property of the `IHybridCiphertext` one time.
- **Hybrid decryption reads the type of the ephemeral key before it decodes the key.** `HybridDecryptor` and
  `PqcEnvelopedCryptoService` accept a classical encapsulation under `id-X25519` for an X25519 recipient key, and for
  an EC recipient key under `id-ecPublicKey` or under one of the three GOST R 34.10 identifiers (Bouncy Castle reads
  such a recipient key as an EC key, and the encryptors then write the ephemeral key under that identifier).
  Everything else is a `CryptographicException`, as before, now without the work of the decoder. The encryptors of
  this library write no other identifier.
- **`MlKemEnvelopedCms.Decrypt` uses the key of the given certificate only** (`net11.0`, experimental). An envelope
  that has no ML-KEM recipient for that certificate raises `CryptographicException`. Before, the platform also
  searched the certificate stores of the user and of the machine, and decrypted for any recipient whose key it found.
- **A key derivation function of your own must return the length it is asked for.** This applies to an
  implementation of `IKeyDerivationFunction` that has only the overload with `outputLength`, given to the streaming
  AEAD or to `PqcEnvelopedCryptoService`. When it returns a key of another length, they raise
  `CryptographicException`. Before, a shorter key was used as it was (16 bytes gave AES-128). The key derivation
  functions of this library are not affected.

### Security

- `MlKemEnvelopedCms.Decrypt` (HEIM-2027-001): a sender could have a private key of the host used, other than the
  key the caller gave, by naming that certificate as the recipient of the envelope.
- PDF validation and time stamps (HEIM-2027-002): the weak-digest policy could be passed with another identifier
  for the same digest; a time stamp with an earlier time, made with the key of an expired authority, made an expired
  signer certificate valid; an authority that did not finish its answer blocked `Sign`; the Bouncy Castle client
  accepted a token whose signature did not verify. Found by the review of these fixes and corrected with them: the
  policy did not look at the time-stamp token, a token of the future made a certificate valid before its time, and
  a signer key of a type other than RSA or EC had no size rule.
- Processor time for a key that the sender chooses (HEIM-2027-004, HEIM-2027-005; found by the security review
  before this release). Bouncy Castle checks a public key with arithmetic before it uses the key, and the time grows
  with the cube of the key size. A ciphertext for `HybridDecryptor` or `PqcEnvelopedCryptoService` whose classical
  encapsulation was a DSA or Diffie-Hellman key with numbers of 16 384 bits cost the recipient 4.4 seconds (a
  genuine ciphertext: 3 milliseconds). A PDF signature whose certificate had an RSA or DSA key of that size cost
  `BouncyCastlePdfSignatureValidator` 4 to 9 seconds. The same review found the defect in code that this branch had
  added and that no released version has: `BouncyCastleTimestampClient` verifies the token since this version, and
  one answer of 5 KB with such a key cost 4.5 seconds after the deadline of the request. All three now read the
  type and the size of the key first. What stays: the largest RSA key that passes (8192 bits) costs Bouncy Castle
  about half a second for each signature.
- PDF validation, content type (the same review; graded low): neither validator required the CMS content type
  `id-data`, so a signature that a key made for another protocol counted as the signature of a document when it
  covered the same bytes. The default check of the certificate purpose still refused a time-stamping or
  code-signing certificate.
- PDF validation, content inside the signature (HEIM-2027-006; the review of the fixes above suspected it and
  called it critical if confirmed, a test confirmed it, and the owner has not rated it): for a detached signature whose CMS structure also carries content, the platform digests the
  carried content and then the bytes of the document. So `MicrosoftPdfSignatureValidator` reported a signature of
  the signer over a longer message that ends with the bytes of a document as a valid signature of that document.
  `BouncyCastlePdfSignatureValidator` refused it, and accepted a structure that carries the whole document, which
  the platform one refused. Both now refuse a signature that carries content. Who could use it: somebody who gets
  the signer to sign a message of which that person controls the end and not the start.
- Three weaknesses that a review of 2027-01-02 found in code that 11.2.0 has too (graded low by the reviewer).
  `BouncyCastlePdfSignatureValidator` did not
  compare the content type of the outer `ContentInfo` with `id-signedData`; that field is outside the signature,
  and the platform validator refused such a structure, so one file had two answers. `HybridDecryptor.Decrypt` and
  `PqcEnvelopedCryptoService.Decrypt` raised `NullReferenceException`, a type that no document states, for a
  ciphertext without its payload or its wrapped key; a caller that catches the documented types did not catch it.
  For a time-stamp token that the CMS code of Bouncy Castle refused, `Timestamp.Error` and the message of the
  exception of `BouncyCastleTimestampClient` held that library's exception with its stack trace. No forged "valid"
  answer came from any of the three.
- Symmetric encryption and random numbers (HEIM-2027-003): the streaming AEAD accepted an empty or short key;
  FF1 had no useful upper length (4000 digits took several seconds of one processor); the random source of the
  Bouncy Castle based classes read the operating system one time only, so two copies of one process state (a
  virtual machine or container started from a snapshot) produced the same keys. It now reads the operating system
  before each output.

### Added

- `PdfValidationOptions.TrustedTimestampCertificates`.
- `RequestTimeout` on the time-stamp clients (`AbstractTimestampClient`).
- `AbstractStreamingAesGcm.MinKeySizeInBytes`.
- `AbstractFormatPreservingEncryption.DefaultMaxLength` and the protected `MaxLength`.
- `IKeyDerivationFunction.DeriveKey(ikm, destination, label, context)`: derives into a buffer of the caller. The
  interface supplies it for an implementation that has only the earlier overload, so such an implementation still
  compiles and gives the same key.
- `ProtectedSecret` (with `SecretProtection`, `ProtectedSecretOptions`, `SecretReader`; namespace
  `DevOnBike.Heimdall.Primitives`, as all types of this entry and the next): a holder for a key that an
  application keeps between two operations. It is an `ISecret`, so every primitive takes it as a key. The secret is
  in pages that the object gets from the operating system (Windows, Linux and macOS on 64 bits): outside the managed
  heap, between two pages without access, and by default without access for any code between two uses. `Protection`
  says what the system gave, and `ProtectedSecretOptions.Required` refuses less. Read these limits before you rely on
  it (measurements: `docs/protected-secret-plan.md`):
  - It protects a key between two uses, not during one. A primitive that takes the key copies it, as before.
  - Code in the process, a debugger and a process that may trace this one are not stopped. On Linux such a process
    reads a page without access through `/proc/<pid>/mem`.
  - Windows does not keep the memory lock of a page without access, and macOS was not measured. On both a secret is
    either without access at rest (the default; on Windows a full dump of the process did not hold it in the tests)
    or locked in physical memory (`NoAccessAtRest = false`; it does not go to the page file, and a dump holds it).
  - Every system limits locked memory, and each secret takes one page of that limit. In the measurements Windows
    with its default working set locked 44 secrets (`SetProcessWorkingSetSize` raises the limit), and Linux with the
    usual limit of 64 KB locked 16 (`RLIMIT_MEMLOCK` or the capability `CAP_IPC_LOCK` raises it). The secrets after
    those have no lock, and `Protection` shows it. Without a lock the page of a secret went to the swap space under
    memory pressure, also with no access at rest.
  - `SecretProtection.ExcludedFromCoreDump` (Linux) is for a core dump of the kernel: such a dump did not hold a
    secret with the mark, and it did hold a page without access that had no mark. `createdump` and `dotnet-dump` do
    not obey the mark; they left out a page without access. The default has both.
  - Code that touches the pages outside a use stops the process (`AccessViolationException`, which no `catch` sees).
    That is the purpose of the pages, and it is also what a defect in a reader does.
  - One use costs about 0.7 microseconds on Linux and 1.5 on Windows with no access at rest (measured). Each secret
    takes at least one page.
  - On other platforms, in a 32-bit process, and where the system refuses the pages, the secret is in an array that
    never moves, and `Protection` is `None`.
  - macOS: the class uses `mmap` there as on Linux, and its tests of behaviour passed in a CI job on macOS. No test
    asks macOS for the state of the pages or writes a dump there, and that job runs only when it is started by hand.
- The library now has `unsafe` code, in two files: the declarations of the system calls that `ProtectedSecret` needs
  (`LibraryImport`, in the form of Microsoft's own code) and the span over its pages. Before this version it compiled
  without `AllowUnsafeBlocks`. Nothing changes for a caller; it is stated here because a reviewer of the package may
  look for it.
- `SecretVault` and `SealedSecret`: any number of keys under one protected pre-key. A `SealedSecret` is a key that
  is encrypted (AES-256-GCM, with a key that HKDF-SHA-512 derives for this one secret) and lies on the ordinary heap;
  it is an `ISecret`. The only key that is not encrypted is the pre-key of the vault, 16 KB of random bytes in one
  `ProtectedSecret`, so the lock limit of the system (16 to 44 secrets in the measurements) does not limit the
  number of keys. The model is the key shielding of OpenSSH, with one pre-key for all secrets of a vault and with
  authenticated encryption. Read these limits before you rely on it:
  - Between two uses a dump of the process holds the encrypted records, and in the tests it held neither a sealed
    secret nor the pre-key (Windows, Linux). During a use the pre-key is in readable pages and the secret is in a
    wiped buffer; a dump of that moment that holds the pre-key opens every secret of the vault.
  - A dump holds the pre-key where `SecretVault.Protection` does not have `NoAccessAtRest`: with
    `NoAccessAtRest = false`, and where the platform has no pages for it (`Protection` is `None`).
    `ProtectedSecretOptions.Required` refuses such a vault.
  - On Windows and macOS the pre-key of a default vault has no memory lock (there a secret is without access at rest
    or locked, not both), so under memory pressure it can go to the page file, as the records can.
  - `SealedSecret.Dispose` does not wipe the record. Until the vault is disposed or the memory is used again,
    whoever has the pre-key and a copy of the memory opens it.
  - A record is not a format: it cannot be stored, and no other process reads it. The vault does not change its
    pre-key while it lives.
  - One use costs one SHA-512 pass over 16 KB, two changes of page protection and one decryption: about 17
    microseconds on Linux and 24 on Windows for a key of 32 bytes (measured).
  - The platform must have AES-GCM.
- `ProtectedSecret.Open()` and `SealedSecret.Open()`, with the new type `SecretAccess`: the read of `Expose` in the
  form of a `using`, for code where a delegate is awkward (two secrets at one time, an early `return`).
  `SecretAccess` is a `ref struct` with `Span`, `Length` and `Dispose`. `Expose` stays the form to prefer: there
  the library ends the read. Read these limits before you use `Open`:
  - Without `Dispose` the read never ends, and no error shows it: the pages of a `ProtectedSecret` stay readable
    and its own `Dispose` wipes nothing while the read is open; the decrypted copy of a `SealedSecret` is never
    wiped. Write `using`.
  - `Span` is valid until `Dispose`. A read of it after that stops the process for a `ProtectedSecret` without
    access at rest (`AccessViolationException`, which no `catch` sees), and gives zeros for a `SealedSecret`. Where
    the pages of a `ProtectedSecret` stay readable between two uses, the read still gives the secret until the
    secret is disposed.
  - A second `Dispose` does nothing. A copy of the value is the same read: the `Dispose` of one copy ends the read
    for all of them, and it cannot end another read of the same secret.
  - The library keeps a `ProtectedSecret` alive while one of its reads is open, so a read that nobody ends also
    keeps the pages of that secret until the process ends.
  - The compiler rules that check these points in the code of this library are not part of the package.
- `Sources/Main/Primitives/README.md` describes each type that holds key material: the problem, the architecture,
  when to use it, examples and limits.

### Key material in memory

More key material is now in a buffer that the garbage collector never moves, so the wipe after use does not leave an
earlier copy behind: the sub-key of the streaming AEAD; the key encryption key, the data encryption key and the
combined secret of `PqcEnvelopedCryptoService`; the private key of a generated key pair (also the decapsulation key
of `MicrosoftHpke.GenerateKeyPair`); the array of
`ISecret.GetBytes()`. The streaming AEAD and `PqcEnvelopedCryptoService` derive their keys through the new overload
of `IKeyDerivationFunction`. The array that the earlier overload returns is an ordinary array, as before.

The same holds for the secrets that one class gives to the next as `byte[]`: the shared secret of every
`IEncapsulation` (`Encapsulate` and `Decapsulate`) and of the key agreement of the hybrid schemes, the key that
`IKeyWrapper.Unwrap` returns, and the `UpdatedPrivateKey` of `HssSigner`. The signatures did not change: the array is
still a `byte[]` that the caller wipes, and that wipe no longer leaves an earlier copy of the array behind.
`BouncyCastleAesKeyWrap.Wrap` and `MlKemEncapsulation` wipe the copies that they make themselves; the copies that
Bouncy Castle makes inside its own objects (of a key encryption key, of the number of a key agreement) stay until
they are collected. `CreateKeyBuffer()` of `AbstractChaCha20Poly1305` and `AbstractXChaCha20Poly1305`, a protected
member that the classes of the library do not call, returns an array that never moves.

Not covered: where Bouncy Castle or the platform returns a secret as a new array (an unwrapped key, a private key
encoding, the random bytes of a new data key, the secret of Composite ML-KEM), that array exists for a short time
before the library moves the bytes and wipes it. The documentation of `SafeByteArray` now says what such a buffer
does not protect against: the page file, a memory dump, code in the same process, an administrator, a snapshot of
the machine, and the copies that Bouncy Castle and the platform make of a key.

`PqcEnvelopedCryptoService.Decrypt` refuses an envelope whose wrapped key is not 16, 24 or 32 bytes long before it
allocates for that key, and does not try the earlier key derivation for it. The exception type is the same as before
(`AuthenticationTagMismatchException`).

### Packaging

- The build of the library now runs fourteen compiler rules of this repository (`Sources/Analyzers`): `async void`, a
  thread that blocks on a task, an interpolated string that depends on the culture of the machine, a new exception
  without the caught one, `default` that is not `null` in a nullable value type, and a new ordinary `byte[]` for a
  value that is a secret by its name; five rules for the types that hold key material (a buffer or an open read
  without `using`, a `SafeByteArray` that outlives one method, a secret that goes into an ordinary array, a buffer
  that leaves the method of its `using`, a copy of an open secret); and three rules for the form of a method (no
  `out` parameter in a declaration, a `Try` method returns `bool`, a method that returns `null` has a nullable
  return type). Each is a build error. The first five reported nothing in the code of 11.2.0.
  The rules are build-time tooling: the package has the same files and the same dependencies as 11.2.0.
- The library is compiled with nullable reference types, and a warning of that analysis is a build error (see
  "Read before you update" for what a caller sees).
- The tests now read every secret buffer that the library allocates on the heap after each operation, also after an
  operation that failed, and require zeros in each buffer that the caller does not get (`Tests/SecretWipeTests.cs`).
  The library reports these buffers to the tests through one internal field, which is `null` in a product. A buffer
  on the stack is not seen.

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
