# Changelog

Changes of the NuGet package `DevOnBike.Heimdall` that a caller can see. The newest version is first.
Only the 11.x line is supported ([SECURITY.md](SECURITY.md)).

## 11.3.0

Security fixes for eight findings of a review of the released 11.2.0 (register entries HEIM-2027-001 to
HEIM-2027-003 in `compliance/cra/registers/vulnerabilities.md`), and for four findings of the review before this
release with what the review of those fixes found (HEIM-2027-004 to HEIM-2027-006, and the PDF entry on the content
type under "Security", which has no register entry), and for the work that one PDF document can cost
(HEIM-2027-007). No data format changed: 11.3.0 reads what 11.2.0
wrote, and 11.2.0 reads what 11.3.0 writes. The version is a minor one because it also adds public classes:
`SecretVault` with `SealedSecret`, and the exception types of the library (under "Added"). No version 11.2.1
exists.

### Read before you update

These changes can turn a call that worked into an exception, or a result that was "valid" into "not valid". The
first one stops a build, and the second and the third one can.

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
- **`ISigner.CreateSignature` has one more overload, with the private key as `ISecret`** (see "Added"). Most callers
  need no change, and an assembly that was compiled against 11.2.0 runs as it is. Three kinds of source code do:
  - A call `CreateSignature(data, key)` with a type of your own that is an `ISecret` and also converts to `byte[]`, or
    that is an `ISecret` and also an `IAsymmetricKeyPair`, is now ambiguous (CS0121). State the one you want, for
    example `(byte[])key` or `(ISecret)key`.
  - A subclass of a signer that has a method `CreateSignature(byte[], ISecret)` of its own gets the warning CS0108.
    An extension method of your own with this signature still compiles and is no longer called.
  - A Visual Basic class that implements `ISigner` must add the method (BC30149): that language does not take a method
    body from an interface.
- **`IKeyDecapsulator.Decapsulate` and `IHybridDecryptor.Decrypt` have one more overload too, with each private key as
  `ISecret`** (see "Added"). The three points above hold for them too; the ambiguous call (CS0121) is one with a type of
  your own that is an `ISecret` and also an `IAsymmetricPrivateKey`, or with the literal `null` for a key. These two
  methods had one overload each until now, so there are more cases than for `ISigner`:
  - An F# class that implements one of the interfaces without type annotations on the parameters does not compile
    (FS0072). Write the types, for example `(privateKey: IAsymmetricPrivateKey, encapsulation: byte[])`.
  - `var f = kem.Decapsulate;` and `var f = decryptor.Decrypt;` do not compile (CS8917). Write the delegate type.
  - Reflection that finds the method by its name only (`GetMethod("Decapsulate")`, `GetMethod("Decrypt")`) raises
    `AmbiguousMatchException`, also in an application that was not compiled again. Give the parameter types.
  - `<see cref="IKeyDecapsulator.Decapsulate"/>` in a documentation comment gives the warning CS0419. Write the
    parameter types in the reference.
  - A subclass of `HybridDecryptor` that hides `Decrypt` with a method of its own, for example for a check before the
    decryption, must hide the new overload too: it does not call the other one.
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
- **PDF signing and validation refuse a document that makes the reader do much more work than its size says.** The
  parser reads at most 16 MiB plus four times the length of the document (and four times what its structural
  streams give when they are decoded; each value costs four bytes more than its length), and makes at most 2,000,000
  dictionary entries. A document above that raises
  `MalformedPdfException`. So does a document whose structural streams decode to more than 128 MiB together, when
  the limit is passed while the form is read: before, the validator left out the fields that it had not read, and
  their signatures were missing in the result. In the tests a form of 9,000 fields that is signed three times
  passes, as separate objects and in one object stream. Validation also refuses a signature whose `/Name`, `/Reason`,
  `/Location`, `/M` or `/SubFilter` is longer than 256 KiB in the file.
- **PDF signing and validation read all fields of a form, or they refuse the document.** Before, the walk through the
  fields ended after 10,000 fields and below 16 levels, and said nothing. The validators then returned no signature for a
  document that was signed, and a signer could give its new field a name that was taken. Now a form can have 500,000
  fields at any depth (counted where the form or a parent lists them). A form with more raises `MalformedPdfException`.
- **PDF validation refuses a document whose signatures cost too much work**, with `MalformedPdfException`. The signatures
  of a document can make the reader digest 256 MiB plus eight times the length of the document. A document that was
  signed again and again costs two times its length, with 100 signatures too. To pass the limit, a document needs signatures
  that cover the same bytes in different ways, or more than four signatures without signed attributes over more than
  128 MiB (a library must read the whole document for each of these). Other work counts there as bytes: each element of a CMS
  structure as 4096, each check with an RSA key by the size of its two numbers, and a byte for a digest algorithm that is
  slow or not known (MD2, for example) as 32, so a document above 10 MB with such a signature and no others is refused. The RSA keys of a document have a limit
  together: 108 keys of 4096 bits, or 13 of 8192 bits; a certificate that occurs more than once counts once.
  A form with many thousands of damaged fields is refused too: each part that the parser skips counts as 512 bytes read.
- **PDF validation refuses a signature or a time-stamp token whose signer names two digest algorithms.** A signer names
  its digest algorithm in two places, and neither is inside the signature: the `digestAlgorithm` field, and the
  signature algorithm where that one names a digest (`sha256WithRSAEncryption`, `ecdsa-with-SHA256`, the parameters of
  RSASSA-PSS). RFC 8933 requires the same algorithm in both. Such a signature has `IntegrityValid = false` and the reason in `Errors`, and
  such a token makes the time stamp invalid. `AllowWeakAlgorithms` does not turn this off. Before, `BouncyCastlePdfSignatureValidator` accepted
  such signatures (see "Security"), and `MicrosoftPdfSignatureValidator` refused them. A signature algorithm that
  the validators do not know is refused in the same way. The signers of this library write one algorithm.
- **PDF validation refuses a CMS structure above 16 MiB or with more than 10,000 parts** (certificates, revocation data,
  signers, attributes and their values), for a signature and for a time-stamp token. Such a signature has
  `IntegrityValid = false` and the reason in `Errors`; such a token makes the time stamp invalid.
- **`MicrosoftPdfSignatureValidator` refuses a signature with two digest attributes.** RFC 5652 allows one with one value.
  Before, it accepted several that were equal. `BouncyCastlePdfSignatureValidator` always refused them.
- **`BouncyCastlePdfSignatureValidator` no longer blames the signature for a time-stamp authority whose RSA key is not one**
  (its modulus has a small factor). `IntegrityValid` is true for a genuine signature, and the time stamp is invalid, as in
  the platform class. `IsValid` is false as before.
- **PDF signing refuses a document whose signed form is longer than 2 GB**, with `UnsupportedPdfException` and before it
  writes a byte. Before, the stream and path overloads wrote a file with wrong offsets and reported no error. A
  document of 2,147,418,112 bytes or more (64 KB below 2 GB) is refused from the start; the last 64 KB before 2 GB
  raised `OverflowException`.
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
- **The exact type of many exceptions is another one.** The library raises types of its own (the table is under "Added").
  A `catch` of the earlier type works as before, because each new type derives from it. The texts are the same but for
  two: the name of a stream filter that a document gives is now one line of at most 300 characters in the text, and
  `BouncyCastleTimestampClient` no longer says that the authority granted a request that it refused. Code that
  compares the exact type does not find it any more: `exception.GetType() == typeof(FormatException)`, a test with
  `Assert.Throws<FormatException>` (use `Assert.ThrowsAny` or the new type), and a log filter or an alert that looks
  for the name of the earlier type.
- `AsymmetricPublicKey.Create` and `AsymmetricPrivateKey.Create` raise `ArgumentNullException` for a missing key
  object of Bouncy Castle of each type. For ML-KEM, ML-DSA, SLH-DSA and EC keys it was a `NullReferenceException`.
- **A key derivation function of your own must return the length it is asked for.** This applies to an
  implementation of `IKeyDerivationFunction` that has only the overload with `outputLength`, given to the streaming
  AEAD or to `PqcEnvelopedCryptoService`. When it returns a key of another length, they raise
  `UnusableKeyException`, which is a `CryptographicException`. Before, a shorter key was used as it was (16 bytes gave AES-128). The key derivation
  functions of this library are not affected.

### Security

- `MlKemEnvelopedCms.Decrypt` (HEIM-2027-001): a sender could have a private key of the host used, other than the
  key the caller gave, by naming that certificate as the recipient of the envelope.
- PDF validation and time stamps (HEIM-2027-002): the weak-digest policy could be passed with another identifier
  for the same digest; a time stamp with an earlier time, made with the key of an expired authority, made an expired
  signer certificate valid; an authority that did not finish its answer blocked `Sign`; the Bouncy Castle client
  accepted a token whose signature did not verify. Found by the review of these fixes and corrected with them: the
  policy did not look at the time-stamp token, a token of the future made a certificate valid before its time, and
  a signer key of a type other than RSA or EC had no size rule. One more way past the same policy was found on 2027-01-02, by
  the review of the signature check: Bouncy Castle digests with the algorithm that the signature algorithm names, and the policy read the
  `digestAlgorithm` field, which anybody can change. So `BouncyCastlePdfSignatureValidator` of 11.2.0 reports a genuine
  signature over SHA-1 or MD5 as valid when that field says SHA-256 (run against the released package), and it does not look at
  the algorithms of a time-stamp token at all. `MicrosoftPdfSignatureValidator` refuses such a file. Who could use it: somebody who finds a collision
  for a document that the signer signed with SHA-1 or MD5; the signature of another message cannot be made with it.
- Processor time for a key that the sender chooses (HEIM-2027-004, HEIM-2027-005; found by the security review
  before this release). Bouncy Castle checks a public key with arithmetic before it uses the key, and the time grows
  with the cube of the key size. A ciphertext for `HybridDecryptor` or `PqcEnvelopedCryptoService` whose classical
  encapsulation was a DSA or Diffie-Hellman key with numbers of 16 384 bits cost the recipient 4.4 seconds (a
  genuine ciphertext: 3 milliseconds). A PDF signature whose certificate had an RSA or DSA key of that size cost
  `BouncyCastlePdfSignatureValidator` 4 to 9 seconds. The same review found the defect in code that this branch had
  added and that no released version has: `BouncyCastleTimestampClient` verifies the token since this version, and
  one answer of 5 KB with such a key cost 4.5 seconds after the deadline of the request. All three now read the
  type and the size of the key first. What stays: the RSA keys that one document can bring cost Bouncy Castle about
  8 seconds together (108 keys of 4096 bits; see "Read before you update"). `MicrosoftPdfSignatureValidator` needs less
  than 0.1 seconds for them.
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
- Processor time and memory for a small PDF (HEIM-2027-007; found by the review of this version on 2027-01-02, in code that
  11.1.0 and 11.2.0 have too). The parser had limits for one object and not for a document. An object stream
  that the parser refused was decoded again for each field that named it: a file of 69,557 bytes cost 24 seconds.
  Form fields whose strings never end were each read to the end of the file: 8 MB cost 38 seconds. One array that
  500 fields name cost 13 seconds for 440 KB. A dictionary of empty keys in a stream took 1.8 GB of memory for
  62 KB, and a false count of objects took 450 MB. Validation and signing had all of them. An independent review of the
  correction led to four more, which are corrected too. One long `/Name` that 100 signature fields share took 20 GB of memory in
  the validator for 62 KB. An array of empty names or empty arrays, object numbers that all fall into one chain of a hash
  table, and a page tree that names one large node many times had no end within 45 seconds, or took 17 seconds, for files of 65 KB to 710 KB.
  The worst file below 1 MB that is known for the parser of this version costs less than 2 seconds and less than 600 MB.
- Processor time for a PDF with many signatures (HEIM-2027-007 too). Each signature covers the document from its first
  byte, and the validators copied and digested all of it for each signature. 100 signature fields that name one signature over 47 MB
  cost `BouncyCastlePdfSignatureValidator` 14 seconds and `MicrosoftPdfSignatureValidator` 2.5 seconds, and a genuine
  document of 48 MB with 100 valid signatures cost the same. The signatures now share the digest of the bytes before
  them, and fields that name one signature share its check: the genuine document takes 0.2 and 0.1 seconds. Before, 100
  certificates with different RSA keys of 8192 bits cost Bouncy Castle 54 seconds for 380 KB, and a CMS structure of 10 MB with millions of
  empty certificates took 2.8 GB of memory. 100 fields that name one structure with 3300 empty attributes cost the platform class on
  Windows 10 seconds for 0.1 MB, and 100 fields with an MD2 signature cost Bouncy Castle more than 15 seconds for 20 MB; both now end
  in less than a second.
- PDF signing of a document just below 2 GB (the same review): see "Read before you update". Nobody can forge a signature
  with it; the signed file was broken, and the caller did not know.
- Symmetric encryption and random numbers (HEIM-2027-003): the streaming AEAD accepted an empty or short key;
  FF1 had no useful upper length (4000 digits took several seconds of one processor); the random source of the
  Bouncy Castle based classes read the operating system one time only, so two copies of one process state (a
  virtual machine or container started from a snapshot) produced the same keys. It now reads the operating system
  before each output.

### Added

- **The library has exception types of its own**, in the namespace `DevOnBike.Heimdall.Exceptions` (owner's order of
  2027-01-02). Each one derives from the type of the platform for that kind of failure, which is the type that 11.2.0
  raised where it had the failure already:

  | Type | Derives from | Raised for |
  |---|---|---|
  | `MalformedPdfException` | `FormatException` | a document that is damaged, is not a PDF, or exceeds a limit |
  | `UnsupportedPdfException` | `NotSupportedException` | an encrypted document, a certification that allows no changes, a stream filter that is not supported |
  | `PdfSignatureSizeException` | `InvalidOperationException` | a signature that is longer than `PdfSigningOptions.SignatureSize` |
  | `InvalidPfxException` | `CryptographicException` | a PFX file that is damaged, was changed, exceeds a limit or has no usable key; a wrong password |
  | `InvalidTimestampException` | `CryptographicException` | an answer of a time-stamping authority that is not a valid time stamp, where the library finds the defect (`MicrosoftTimestampClient` lets the platform find most of them) |
  | `TimestampTimeoutException` | `TaskCanceledException` | no complete answer within `RequestTimeout` |
  | `InvalidCiphertextException` | `CryptographicException` | a ciphertext that is changed, not complete or for another key |
  | `UnusableKeyException` | `CryptographicException` | a certificate without an ML-KEM private key, a private key above 64 KB, a derived key of a wrong length |
  | `UnsupportedAlgorithmException` | `NotSupportedException` | an algorithm or a key type that the library does not support |
  | `UnsupportedPlatformException` | `PlatformNotSupportedException` | an algorithm that the system does not have |
  | `SecretProtectionException` | `InvalidOperationException` | a protection of `SecretVaultOptions.Required` that the system did not give |
  | `DamagedSecretException` | `CryptographicException` | a sealed secret or a master key that was changed in memory |

  Only the library makes them: they have no public constructor. An error in an argument is an `ArgumentException` or a
  type that derives from it, and a use after `Dispose` is an `ObjectDisposedException`, as before. The platform and
  Bouncy Castle also raise exceptions of their own that the library lets through. An example is the
  `AuthenticationTagMismatchException` of the `Microsoft...` ciphers, where the `BouncyCastle...` ciphers raise
  `InvalidCiphertextException`; `CryptographicException` is the base type of both. `BouncyCastleChaCha20Poly1305`,
  `BouncyCastleXChaCha20Poly1305` and `BouncyCastleAesKeyWrap` still raise the exception of Bouncy Castle
  (`Org.BouncyCastle.Crypto.InvalidCipherTextException`, with a capital T), which is not a `CryptographicException`.
- **`IPfxReader`**, in the namespace `DevOnBike.Heimdall.Certificates` (owner's order of 2027-01-02): reads a PFX file (PKCS #12)
  with its password and puts the private key into a `SecretVault`, with no copy of it in ordinary memory.
  `MicrosoftPfxReader` and `BouncyCastlePfxReader` give the same answer for the same file, except for 3DES and RC2 on a
  platform that does not have them (`UnsupportedPlatformException`, the first one only):

  ```csharp
  using var vault = SecretVault.Create();
  using var invoice = new MicrosoftPfxReader().Read("invoice.pfx", password, vault); // password: an ISecret, UTF-8

  var options = new PdfSigningOptions { Certificate = invoice.Certificate, PrivateKey = invoice.PrivateKey };
  ```

  They read files with PBES2 (PBKDF2, AES-CBC) and with the older encryption of PKCS #12 (3DES, RC2), and a key of each
  type. They refuse a file without a MAC, with more than one private key, above 1 MiB, or with an iteration count above 600,000
  (`InvalidPfxException`), and PBMAC1 and protection by a public key (`UnsupportedAlgorithmException`). Measurements and limits:
  `Sources/Main/Primitives/README.md`, "Two PDF keys in a console application".
- `PdfValidationOptions.TrustedTimestampCertificates`.
- **`IClock`**, in the namespace `DevOnBike.Heimdall.Timing` (owner's order of 2027-01-02), with one property, `Now`. PDF signing
  and validation read it through `Clock` in `PdfSigningOptions` and `PdfValidationOptions`, when `SigningTime` or
  `VerificationTime` is not set. The default is `SystemClock`, so nothing changes for a caller that sets no clock.
  `new SystemClock(timeProvider)` takes the time of a `TimeProvider`, also of a `FakeTimeProvider` in a test:

  ```csharp
  services.AddSingleton<IClock, SystemClock>();

  var options = new PdfValidationOptions { TrustedCertificates = roots, Clock = clock }; // lives as long as the application
  ```

- `RequestTimeout` on the time-stamp clients (`AbstractTimestampClient`).
- `AbstractStreamingAesGcm.MinKeySizeInBytes`.
- `AbstractFormatPreservingEncryption.DefaultMaxLength` and the protected `MaxLength`.
- `IKeyDerivationFunction.DeriveKey(ikm, destination, label, context)`: derives into a buffer of the caller. The
  interface supplies it for an implementation that has only the earlier overload, so such an implementation in C#
  still compiles and gives the same key.
- `ISigner.CreateSignature(byte[] data, ISecret privateKey)`, and the same method on `Ed25519Signer`, `MlDsaSigner`,
  `SlhDsaSigner`, `MicrosoftMlDsaSigner` and `MicrosoftSlhDsaSigner`: signs with a private key from a secret, for
  example a `SealedSecret` (below). The secret holds the same bytes as the array of the other overload (PKCS#8 in
  DER). The key is open for the time of the call, in a buffer that is wiped at its end, also after a failure. This
  buffer is the only copy that the method wipes: it has no control over the copies that Bouncy Castle and the platform
  make in their own objects. `data` or a key that is `null` is an `ArgumentNullException`. The interface supplies the
  method for an implementation that has only the earlier overloads, so such an implementation in C# or F# still
  compiles. `IStatefulSigner` (HSS/LMS) does not have it: each signature changes that private key.
- `IKeyDecapsulator.Decapsulate(ISecret privateKey, byte[] encapsulation)`, and the same method on
  `MlKemEncapsulation`, `MicrosoftMlKemEncapsulation` and `CompositeMlKemEncapsulation` (`net11.0`); and
  `IHybridDecryptor.Decrypt(ciphertext, ISecret classicalPrivateKey, ISecret pqcPrivateKey)`, also on
  `HybridDecryptor`. The secrets hold the same bytes as the `Content` of the key objects (PKCS#8 in DER). Each key is
  open in a buffer that is wiped at the end, also after a failure; `HybridDecryptor` opens the two keys one after the
  other, and none for a ciphertext without a payload. The interfaces supply both methods for an implementation that has
  only the earlier overload. A dump after the call can still show the
  key, because the algorithms keep copies that this library cannot wipe. Measured for ML-KEM-768: Windows keeps the seed
  of a key that `MicrosoftMlKemEncapsulation` used, and Bouncy Castle (`MlKemEncapsulation`, and the classical key of
  each `HybridDecryptor`) keeps the key on both systems; 24 dumps after `MicrosoftMlKemEncapsulation` on Linux showed no
  part of it. Composite ML-KEM, the other sizes and macOS were not measured. The guide has the table.
  `PqcEnvelopedCryptoService` has no such overload.
- `PdfSigningOptions.PrivateKey`: the private key of a PDF signature as `ISecret` (an unencrypted PKCS#8 key in DER, RSA
  or EC), for example a `SealedSecret` (below). The certificate then needs its public part only; a private key that it
  has is not used. Null, the default, takes the key of the certificate, as before. A secret that is not the key of the
  certificate is an `ArgumentException`. The key is read one time for each signature, and its buffer is wiped before a
  time-stamping authority is asked. The reason for the option: `CopyWithPrivateKey` of .NET leaves copies of the key in
  ordinary memory. With `MicrosoftPdfSigner` and an RSA key on Windows no dump after a signature held the key. On Linux
  OpenSSL leaves copies in the memory that it releases, unless a setting of glibc overwrites that memory, and an EC key
  can leave a copy on Windows too. `BouncyCastlePdfSigner` takes the option too, and Bouncy Castle keeps copies that
  nobody wipes. The guide has the measurements and the setting. A class of your own that derives from
  `AbstractPdfSigner` must read the option itself: when it is set, the certificate can be without a private key.
- `SecretVault`, `SealedSecret` and `SecretAccess` (namespace `DevOnBike.Heimdall.Primitives`): any number of secrets
  in the memory of the process, so that a dump between two uses does not hold them.

  ```csharp
  using var vault = SecretVault.Create();          // once, for the application

  using SealedSecret key = vault.Seal(keyBytes);   // encrypts a copy; wipe keyBytes after it
  using SealedSecret fresh = vault.SealRandom(32); // or a new random key

  byte[] box = aes.Encrypt(key, data);             // every cipher takes it as a key (ISecret), ISigner as a private key

  using var open = key.Open();                     // or read the bytes; the end of the using wipes them
  byte[] tag = HMACSHA256.HashData(open.Span, message);
  ```

  Each secret is encrypted (AES-256-GCM, with a key that HKDF-SHA-512 derives for this one secret) and lies on the
  ordinary heap. The only key that is not encrypted is the master key of the vault: 16 KB of random bytes in pages of
  the operating system, outside the managed heap, between two pages without access, and without access for any code
  between two uses. The model is the key shielding of OpenSSH, with one master key for all secrets and with
  authenticated encryption. Read these limits before you rely on it:
  - `SecretVault.Create()` throws `InvalidOperationException` where the system cannot keep the master key out of a dump
    (a 32-bit process, a platform that is not Windows, Linux or macOS). `SecretVaultOptions.Required` changes what the
    vault requires: with `SecretProtection.None` it takes what the system gives, and `SecretVault.Protection` says what
    that is.
  - It protects a secret between two uses, not during one. In the tests a full dump between two uses held neither a
    sealed secret nor the master key (Windows, Linux). While a secret is sealed or opened (some tens of microseconds)
    the master key is readable, and a dump of that moment opens every secret of the vault. A secret that you opened is
    readable until its `Dispose`.
  - Linux has two kinds of dump. `createdump` and `dotnet-dump` leave out a page without access. A core dump that the
    kernel writes leaves out a page with the mark `SecretProtection.ExcludedFromCoreDump`: the vault asks for the mark,
    and `Protection` says whether the kernel accepted it. On Linux, add it to `Required` where such a dump matters;
    Windows and macOS do not have it and refuse it.
  - On Windows and macOS the master key of a default vault has no memory lock, so under memory pressure it can go to
    the page file, as the encrypted secrets can. `Required = SecretProtection.LockedInMemory` gives the lock there, and
    a dump then holds the master key: these systems give one of the two (macOS was not measured). Linux gives both
    while its limit on locked memory allows 16 KB (`RLIMIT_MEMLOCK` or the capability `CAP_IPC_LOCK` raises it; on
    Windows `SetProcessWorkingSetSize` does).
  - Without `Dispose` of an open read the decrypted copy is never wiped, and no error shows it: write `using` in front
    of `Open()`. After `Dispose` its `Span` reads zeros.
  - The bytes that you gave to `Seal` are yours to wipe. A `string` cannot be wiped.
  - Code in the process, a debugger and a process that may trace this one are not stopped. On Linux such a process
    reads a page without access through `/proc/<pid>/mem`.
  - `SealedSecret.Dispose` does not wipe the encrypted record. Until the vault is disposed or the memory is used again,
    whoever has the master key and a copy of the memory opens it.
  - A sealed secret cannot be stored, and no other process reads it. The vault does not change its master key while it
    lives.
  - One use costs one SHA-512 pass over 16 KB, two changes of page protection and one decryption: about 17
    microseconds on Linux and 29 on Windows for a key of 32 bytes (measured).
  - The platform must have AES-GCM (`PlatformNotSupportedException`).
  - macOS: no test asks macOS for the state of the pages or writes a dump there, and the CI job on macOS runs only
    when it is started by hand.
- The library now has `unsafe` code, in two files: the declarations of the system calls for these pages
  (`LibraryImport`, in the form of Microsoft's own code) and the span over the pages. Before this version it compiled
  without `AllowUnsafeBlocks`. Nothing changes for a caller; it is stated here because a reviewer of the package may
  look for it.
- `Sources/Main/Primitives/README.md` is the guide for these types: a start in ten lines, the problem, when to use
  which type, examples (an ASP.NET Core application with two secrets from its start to its stop, an API key that
  `HttpClient` sends and that a dump between two requests does not show, and two PDF keys in a console application) and
  limits.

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

- The build of the library now runs twenty-two compiler rules of this repository (`Sources/Analyzers`): `async void`, a
  thread that blocks on a task, an interpolated string that depends on the culture of the machine, a new exception
  without the caught one, `default` that is not `null` in a nullable value type, and a new ordinary `byte[]` for a
  value that is a secret by its name; five rules for the types that hold key material (a buffer or an open read
  without `using`, a `SafeByteArray` that outlives one method, a secret that goes into an ordinary array, a buffer
  that leaves the method of its `using`, a copy of an open secret); three rules for the form of a method (no
  `out` parameter in a declaration, a `Try` method returns `bool`, a method that returns `null` has a nullable
  return type); one for the debugger (a `DebuggerDisplay` attribute names one private member); two for the
  exceptions of the library (it makes its own types, and each type holds its texts itself); one for the files (one
  file holds one type and has its name); and four for `IDisposable` (an object that nobody disposes on some path, one that
  is in use after its `using`, a type that does not dispose what it makes, a method that disposes an object of its
  caller). Each is a build error.
  The first five reported nothing in the code of 11.2.0.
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
