# 05 Information and instructions to the user

Task T8 of [CRA-TASK.md](CRA-TASK.md). This file gives the items of Annex II of
Regulation (EU) 2024/2847 ("the regulation") for the library
`DevOnBike.Heimdall`. The "user" of a library is the developer who integrates
it ("the integrator").

Status of this file:

- It is a voluntary record. The owner decided on 2026-12-22 that the publisher
  is not treated as the manufacturer today
  ([01-scope-and-role.md](01-scope-and-role.md), sections 4.9 and 7). Where
  this file says "manufacturer", it names the role of Annex II, not a fact.
- It makes no statement that the product meets the regulation.
- It describes version 11.2.0, which was released on 2026-12-22 (corrected
  on 2027-01-01; the file said "not released"). Statements about behaviour
  are true for that version; older versions differ (item 5, point 15).
- It does not describe 11.3.0. The fixes of the register entries
  HEIM-2027-001 to HEIM-2027-003 are in the working tree of branch
  `cra-file` and are not released. They change limits and defaults that
  items 5 and 8 describe (`CHANGELOG.md`, section 11.3.0, "Read before you
  update"). This file is to be updated after the merge.
  Corrected on 2027-01-02: the fixes are committed on that branch since
  2027-01-01 (commit `dc8c2ef`, pull request #14); they are not merged and
  not released.
- State on 2027-01-02 for 11.3.0, in the working tree of branch `cra-file`
  (uncommitted on 2027-01-02, not released). Two things in it concern a
  user, and this file does not describe them in its items:
  - A breaking source change in a minor version. `SafeByteArray` and
    `SafeByteSpan` move from the namespace `DevOnBike.Heimdall` to
    `DevOnBike.Heimdall.Primitives` (owner's decision of 2027-01-02). Code
    that names one of them does not compile until it has `using
    DevOnBike.Heimdall.Primitives;`, and an assembly that was compiled
    against 11.2.0 and uses one of them must be compiled again. Code that
    gives its keys as `ISecret` and does not name the two types needs no
    change. The user reads it in `CHANGELOG.md`, section 11.3.0, first point
    of "Read before you update", and in the release notes of the package
    (item 8(c) below).
  - New public classes that hold a key between two uses: `SecretVault` with
    `SealedSecret` (`ProtectedSecret` was the third until the owner made it
    internal later on 2027-01-02). They have
    limits that the user must read before relying on them. They are in the
    comments of the classes, in `CHANGELOG.md`, section 11.3.0, "Added", and
    in `Sources/Main/Primitives/README.md`. Item 5 has no point for them.
- State later on 2027-01-02 for 11.3.0, also in the working tree and
  uncommitted: the fixes of four findings of the security review before
  that version
  ([registers/security-reviews.md](registers/security-reviews.md),
  section 1.11). They add conditions that a user of PDF validation, of the
  time-stamp clients and of the hybrid schemes must know, and the items of
  this file do not have them. Source of each: `CHANGELOG.md`, section
  11.3.0, "Read before you update", and the code named here.
  - Bounds on a key from outside (`Sources/Main/PdfSigning/PublicKeyBounds.cs`,
    limits in `Sources/Main/PdfSigning/PdfLimits.cs`). Both PDF validators
    and both time-stamp clients refuse the key of a signer or of a
    time-stamp authority before they verify with it, when it is an RSA key
    with a modulus above 8192 bits or a public exponent above 256 bits, a
    DSA key with primes above 3072 and 256 bits, or a key of a type that
    is not on the list of that class (RSA, also under the RSASSA-PSS
    identifier, EC, Ed25519, Ed448, ML-DSA, SLH-DSA, DSA). A validator
    reports such a signature as not valid, with the reason; a client
    raises `CryptographicException`. The bounds are not an option:
    `PdfValidationOptions.AllowWeakAlgorithms` does not turn them off. A
    document or an authority with a larger key, which 11.2.0 accepted, is
    refused.
    Added later still on 2027-01-02, after the review of the fixes: an EC
    key passes only when it names its curve; a key that states the numbers
    of a curve of its own is refused. The chain of a certificate with a
    refused key is not built (`CertificateChainValid` is false), and a
    certificate with such a key that the document carries is not given to
    the chain engine. More exact for the result: for the key of a signer
    the validators report `IntegrityValid` as false; for the key of a
    time-stamp authority they report the time stamp as not valid, so
    `IsValid` is false while `IntegrityValid` stays true (`CHANGELOG.md`,
    the same section).
  - What stays after it, as `CHANGELOG.md` states (corrected later on
    2027-01-02; until then this point gave half a second for each
    signature, and no sum): the RSA keys of one document have a limit
    together, 108 keys of 4096 bits or 13 of 8192 bits. They cost the
    Bouncy Castle classes about 8 seconds of processor time (108 keys of
    4096 bits). A document above the limit is refused with
    `MalformedPdfException`.
  - The content type of a PDF signature. Validation refuses a signature
    whose CMS content type is not `id-data`, in the structure and in the
    signed attribute (`ContentTypeError` in
    `Sources/Main/PdfSigning/AbstractPdfSignatureValidator.cs`). No option
    turns it off.
    Added later still on 2027-01-02: the same rule refuses a signature
    that has signed attributes and no content-type attribute among them,
    and a signature whose CMS structure carries content of its own (both
    sub-filters that the validators read are detached signatures). The
    second case is a security fix for the released 11.2.0, register entry
    HEIM-2027-006: until 11.3.0 is released, the validators of 11.2.0
    accept such signatures, each one kind of them (`CHANGELOG.md`, section
    11.3.0, "Security").
  - Hybrid decryption (`HybridDecryptor`, `PqcEnvelopedCryptoService`)
    refuses a ciphertext whose ephemeral key is written under another
    algorithm identifier than that of the recipient's key type
    (`Sources/Main/PostQuantumCryptography/HybridKeyAgreement.cs`). The
    exception type is `CryptographicException`, as before.
    More exact since later that day: an X25519 recipient reads `id-X25519`;
    an EC recipient reads `id-ecPublicKey` and three GOST R 34.10
    identifiers. The parameters of an EC key in that place are not
    checked.
  - No independent review of these fixes is complete on 2027-01-02
    ([GAPS.md](GAPS.md), item G-II-3, sub-point j), so these points
    describe code that can still change before the release.
    Corrected later still that day: a review by reading is complete, and
    the code changed after it, as the additions above say. The attacker's
    pass is not made, and the later form was read by no independent
    party; the last sentence stands.
- Native AOT, state on 2027-01-02. The library was published with Native
  AOT once, by hand, on two systems; root `README.md`, section "Native
  AOT", says what was measured and what was not run (macOS, Linux with the
  GNU C library, Arm64, the test suite as an AOT program). No CI job
  repeats it, and the project file does not set `IsAotCompatible`, so this
  is a measurement and not a statement of support. One limit from that
  section concerns a user with and without AOT: in a program that sets
  `InvariantGlobalization`, the text of a visible PDF signature loses each
  letter that has a mark; the signature stays valid. Item 5 has no point
  for it.
- Each item names its source. Where a value is not known, the item says so.

Items are named by their number and a short neutral label; the wording of the
legal text is not reproduced.

## Where the user finds this information today

| Place | What it holds |
| --- | --- |
| The readme inside the package (`Sources/Main/README.md`, shown on nuget.org) | The feature list, the address for vulnerability reports, the supported version lines and their end dates, and a link to this file |
| `README.md` of the repository | Features with examples, the validation options of PDF signatures, the security section with "Conditions of secure use" |
| `SECURITY.md` | How to report a vulnerability, what happens next, supported versions |
| Documentation comments of the public types (shipped as `DevOnBike.Heimdall.xml` in the package) | Limits and security notes of each class and option |
| `CHANGELOG.md` of the repository (since commit `7b4204e`); its short form is `PackageReleaseNotes` in `Sources/Main/Main.csproj`, which goes into the package | What a caller can see in each version, from 11.2.0 on: the changes that can break an application first ("Read before you update"), then the security changes with the register entries, what was added, and known limits |
| This file | All items of Annex II in one place |

The links from the package to `SECURITY.md`, to this file and to
`CHANGELOG.md` point to the default branch. Corrected on 2027-01-01: the
branch was merged on 2026-12-22, and the three files are on `master` since
commit `7a10fc7` (`git ls-tree origin/master`). The links themselves were
not opened for this file.

## Item 1: manufacturer and contact

| Element | Value | Source |
| --- | --- | --- |
| Name | `Sharp IT, Maciej Rychter`, as given by the owner. A sole proprietorship: a natural person who does business, not a legal person. The packages name the author `DevOnBike` | Owner's statement of 2026-12-22, not verified; `Sources/Main/Main.csproj` (`Authors`) |
| Postal address | `Warsaw, Poland`, as given by the owner. This is a city, not a full postal address; the full postal address is not recorded here. Annex II, item 1, names a postal address | Owner's statement of 2026-12-22, not verified |
| E-mail address or other digital contact | `devonbike@gmail.com` (owner's decision of 2026-12-22), and the private reporting form of item 2 | `SECURITY.md` |
| Website | `https://github.com/DevOnBike/Security` | `Sources/Main/Main.csproj` (`RepositoryUrl`) |

The owner was told that this repository is public and chose to publish the
name, the city and the e-mail address.

## Item 2: single point of contact for vulnerabilities; disclosure policy

| Element | Value | Source |
| --- | --- | --- |
| Where to report a vulnerability, preferred | `https://github.com/DevOnBike/Security/security/advisories/new` (repository page, tab "Security", button "Report a vulnerability"). Private and tracked | `SECURITY.md` |
| Second contact, for reports and questions | `devonbike@gmail.com` (owner's decision of 2026-12-22). E-mail is not encrypted: send no exploit details in the first message, and ask for the private form or another channel | `SECURITY.md` |
| Coordinated vulnerability disclosure policy | [07-vulnerability-handling.md](07-vulnerability-handling.md), section 8; summary in `SECURITY.md` | |

Two means of contact exist now: a web form and an e-mail address (Art. 13(17)
asks for a choice of means that is not limited to automated tools). Limits:
one person reads both; the mailbox was not tested for this file. `SECURITY.md`
is on the default branch since 2026-12-22 (corrected on 2027-01-01). No
report has arrived through the form (read on 2027-01-01); the mailbox was
not read.

## Item 3: identification of the product

| Element | Value | Source |
| --- | --- | --- |
| Name | `DevOnBike.Heimdall` | `Sources/Main/Main.csproj` (`PackageId`) |
| Type | Software library for .NET (NuGet package) | |
| Version | The package version, for example 11.2.0. It is also in the assembly (`InformationalVersion`, with the source commit) | `Sources/Main/Main.csproj` |
| Target frameworks | `net10.0`, `net11.0` | `Sources/Main/Main.csproj` |
| Unique identification of one package file | Its SHA-256 in `SHA256SUMS.txt` of the release, and its build provenance | [evidence/README.md](evidence/README.md), section 4 |

## Item 4: intended purpose, security environment, functions and security properties

**Intended purpose.** Cryptographic building blocks for .NET applications:
authenticated encryption, key wrapping and derivation, format-preserving
encryption, password hashing, classical and post-quantum signatures and key
encapsulation, PDF signing and signature validation, random numbers. Source:
`Sources/Main/Main.csproj` (description), `README.md` ("Features").

**Security environment.** The library runs inside the process of the
application and with its rights. It expects: a .NET runtime and an operating
system that are not compromised and are kept up to date; keys kept by the
application in a suitable key store (the library stores none); an attacker who
cannot read the memory of the process. Source:
[02-risk-assessment.md](02-risk-assessment.md), section 4.

**Essential functions.** The interfaces in
`Sources/Main/Cryptography/Abstractions/`,
`Sources/Main/Hashing/Abstractions/`,
`Sources/Main/PostQuantumCryptography/Abstractions/` and
`Sources/Main/PdfSigning/Abstractions/`. Most algorithms have two
interchangeable implementations, one on the .NET runtime (`Microsoft*`) and one
on Bouncy Castle (`BouncyCastle*`).

**Security properties.**

- No listening network interface. Outbound traffic only for time-stamping,
  when the integrator configures it, and for certificate chain building, when
  the integrator allows downloads or online revocation checks. Chain building
  itself runs by default since 11.2.0, with downloads and revocation checks
  off ([00-inventory.md](00-inventory.md), section 4.1;
  [02-risk-assessment.md](02-risk-assessment.md), row B2-1).
- No storage, no telemetry, no log
  ([03-annex-I-mapping.md](03-annex-I-mapping.md), Part I, point (2)(g)).
- Key material is held in buffers that are zeroed after use
  (`Sources/Main/Primitives/SafeByteArray.cs`; the path is that of branch
  `cra-file`, and in 11.2.0 the file is `Sources/Main/SafeByteArray.cs` and
  the type is in the namespace `DevOnBike.Heimdall`).
- Parsers of data from outside have fixed resource limits and report malformed
  input with documented exception types (`Sources/Main/PdfSigning/PdfLimits.cs`;
  [02-risk-assessment.md](02-risk-assessment.md), sections 6.2 and 6.3).
- Defaults: [00-inventory.md](00-inventory.md), section 4.2.

## Item 5: circumstances that can lead to significant risks

Each point names the risk row of
[02-risk-assessment.md](02-risk-assessment.md), section 6, where the reasoning
and the evidence are.

1. **What the signer sees.** The PDF signer signs the bytes it is given and
   does not show them. The application must show the document to the person
   before it signs. (P1-4)
2. **Say whom you trust when you validate a PDF signature.** Since 11.2.0 the
   certificate chain is checked by default
   (`PdfValidationOptions.ValidateCertificateChain` is `true`): a signature
   whose certificate does not chain to `TrustedCertificates`, or to the trust
   store of the operating system when that list is empty, has
   `IsValid == false`. What the caller still decides:
   - *Which anchors.* With an empty `TrustedCertificates` every authority in
     the operating system's store is trusted. That store is broad. Give your
     own anchors when you expect signers from known authorities.
   - *Which signer.* A valid chain says that an authority you trust issued
     the certificate. It does not say that the signer is the party you
     expect: compare `PdfSignatureInfo.SignerCertificate` with that party.
   - *Integrity only.* `ValidateCertificateChain = false` is the explicit
     opt-out. `IsValid` then says that the signed bytes are unchanged, and
     nothing about who signed.

   (P2-3)
3. **Revocation is not checked by default.** Set
   `PdfValidationOptions.RevocationMode` when a revoked certificate must be
   rejected. (P2-4)
4. **Online checks contact addresses from the document.** With online
   revocation or `AllowCertificateDownloads`, the server contacts addresses
   that come from certificates inside the validated document. (B2-1)
5. **Later revisions of a signed PDF.** A revision that a later valid
   signature covers is accepted, and what it changed is not analysed. Set
   `RequireWholeDocumentCoverage` when each signature must cover the whole
   file. (P2-2)
6. **Size of documents to validate.** Validation holds the whole document in
   memory. Since 11.2.0 `PdfValidationOptions.MaxDocumentLength` bounds its
   size for all three `Validate` overloads; a larger document gives
   `FormatException`. The default is 256 MiB, which is large for a server
   that takes uploads: set it to the largest document the application
   expects, and limit how many documents are validated at once. (P2-1)
   In 11.1.0 and 11.2.0 a small document can cost much processor time and
   memory too (HEIM-2027-007), and this setting does not stop it: validate
   documents from others in a process that has limits of its own until
   11.3.0 is released.
7. **One key, one context.** The AEAD interfaces take no associated data. A
   ciphertext made for one purpose can be presented for another purpose under
   the same key. Use a separate key for each purpose. (P8-3)
8. **Message limit for 96-bit nonces.** With ChaCha20-Poly1305 and AES-GCM do
   not encrypt more than about 2^32 messages under one key. For more, use
   XChaCha20-Poly1305 or AES-GCM-SIV. (P8-4)
9. **Streaming decryption.** If `IStreamingAead.Decrypt` throws, discard
   everything it wrote to the output; a cut stream is found only at its end.
   (P9-2)
10. **Stateful signatures (HSS/LMS).** Store
    `StatefulSignatureResult.UpdatedPrivateKey` durably before the signature
    leaves the system. A one-time key that is used twice permits forgery. Do
    not restore such a key from a backup. (P14-1)
11. **Format-preserving encryption is deterministic.** Equal inputs with an
    equal tweak give equal outputs, and small domains give weak protection;
    inputs with fewer than 1 000 000 possible values are refused. (P7-1)
12. **Old password records.** Verification accepts PBKDF2 records down to
    `PasswordHasherOptions.MinIterationsOnVerify` (default 1 000). Raise it to
    the weakest record still stored, and hash the password again at the next
    login. The library has no function that reports a weak record. (P6-2)
13. **`MlKemEnvelopedCms` gives confidentiality only.** A modified envelope
    can decrypt, without an error, to altered data. Sign the content when the
    receiver must know that it was not changed. (P16-1)
14. **Time-stamping.** The client accepts `http` addresses and does not check
    the certificate of the authority when it signs. Use an `https` address of
    an authority you trust; the token is checked when the document is
    validated with chain validation on, which is the default since 11.2.0.
    The owner accepted this risk on 2026-12-22. (P4-3)
15. **Versions before 11.2.0** do not have the hardening of the PDF parser and
    validator, of the password hashers and of `EmailFpe`
    ([registers/vulnerabilities.md](registers/vulnerabilities.md)). Their PDF
    validator checks integrity only unless the caller sets
    `ValidateCertificateChain`, so by default it reports a signature made
    with any certificate as valid, and it has no document size limit
    (points 2 and 6). The 10.x and 0.0.x lines are not supported (item 7). Do
    not use these versions for input from untrusted parties.
16. **Experimental interfaces.** Types marked `[Experimental]` (`SYSLIB5006`,
    `SYSLIB5009`: HPKE, the .NET implementations of ML-KEM, ML-DSA and SLH-DSA,
    Composite ML-KEM, `MlKemEnvelopedCms`) rest on runtime interfaces that can
    change.
17. **Keys in memory.** The library zeroes its own key buffers. Copies held by
    the application, by the runtime or by Bouncy Castle, and passwords passed
    as `string`, are outside its control. (B4-1)
18. **Hybrid ciphertexts and versions.** Since 11.2.0 the key of
    `HybridEncryptor`/`HybridDecryptor` and of `PqcEnvelopedCryptoService` is
    bound to both encapsulations of the ciphertext. A hybrid ciphertext
    written by 11.2.0 or later cannot be read by an earlier version, so
    update every reader before the first writer. Ciphertexts written by
    earlier versions stay readable by default; for such a ciphertext one
    message has several valid forms (a changed encoding of the ephemeral key
    is not detected). When no earlier ciphertext is left, construct the
    decrypting class with `acceptLegacyKeyDerivation: false`, which refuses
    them; it also avoids double work for a forged envelope. The public keys
    of the recipient are not bound into the key. In
    `PqcEnvelopedCryptoService` the binding goes through the context of the
    key derivation function: an `IKeyDerivationFunction` of your own must
    use its context, or the binding is lost. If you subclass
    `PqcEnvelopedCryptoService`: new envelopes derive their key with
    `DeriveKey(byte[], byte[])`, so an override of `DeriveKey(byte[])` alone
    no longer changes it (that overload is marked obsolete); override both,
    and override `CreateLegacyKeyWrappingKeyForDecryption` together with
    `CreateKeyWrappingKeyForDecryption`. A subclass written before 11.2.0
    whose `CreateKeyWrappingKeyForDecryption` returns the earlier key cannot
    open what the base class writes until it is updated. A malformed
    ephemeral key in a ciphertext raises `CryptographicException`.
    (P15-1, P15-2; commits `886797c` and `d00ce82`; tests in
    `Tests/Pqc/HybridKeyBindingTests.cs` and
    `Tests/Pqc/PqcEnvelopeExtensionTests.cs`.)

Where these conditions are stated outside this file. Points 1, 6, 7, 9 and 14
were in this file only until 2026-12-22. They are now also in the
documentation comments, which ship in the package, and in `README.md`,
section "Conditions of secure use":

| Point | Documentation comment |
| --- | --- |
| 1 | `Sources/Main/PdfSigning/Abstractions/IPdfSigner.cs` |
| 6 | `Sources/Main/PdfSigning/Abstractions/IPdfSignatureValidator.cs`; `Sources/Main/PdfSigning/PdfValidationOptions.cs` (`MaxDocumentLength`) |
| 7 | `IChaCha20Poly1305.cs`, `IXChaCha20Poly1305.cs`, `IAesGcm.cs`, `IAesGcmSiv.cs`, `IAsconAead128.cs` in `Sources/Main/Cryptography/Abstractions/` |
| 9 | `Sources/Main/Cryptography/Abstractions/IStreamingAead.cs` |
| 14 | `Sources/Main/PdfSigning/Abstractions/ITimestampClient.cs` |

Point 18 is stated in the class summaries of
`Sources/Main/PostQuantumCryptography/HybridEncryptor.cs`,
`HybridDecryptor.cs` and `PqcEnvelopedCryptoService.cs`, in `README.md`
(the paragraph "Changed in 11.2.0") and, in short, in the readme inside the
package (`Sources/Main/README.md`), since commit `d00ce82`. The condition
on a key derivation function of the caller is in this file only.

These changes, and the changes behind points 2 and 6, are in commit `49fa812`.
They are released in 11.2.0 since 2026-12-22 (corrected on 2027-01-01). The
readme inside the package
(`Sources/Main/README.md`) does not repeat the list; it links to this file.

## Item 6: internet address of the EU declaration of conformity

None. No declaration exists;
[06-eu-declaration-of-conformity.DRAFT.md](06-eu-declaration-of-conformity.DRAFT.md)
is an unsigned template.

## Item 7: technical security support and end of the support period

| Element | Value | Source |
| --- | --- | --- |
| Type of support | Security fixes, released as a new version of the package on nuget.org, free of charge | [09-support-period.md](09-support-period.md), section 1 |
| Supported lines | 11.x only (owner's decision of 2026-12-22) | The same |
| End date, 11.x | December 2031 | The same; `SECURITY.md` |
| Lines 10.x and 0.0.x | Not supported. Move to 11.2.0 or later, which also targets `net10.0` | The same, section 1.1; `SECURITY.md` |
| Which version gets the fix | The latest version of the 11.x line | The same |

The 10.x line is not supported: no 10.x version has the fixes of
HEIM-2026-002 and none will be released. Version 11.2.0 is on nuget.org
since 2026-12-22 (corrected on 2027-01-01). The 10.x versions are not marked
as deprecated on nuget.org on 2027-01-01. How much the public API changed between 10.x and 11.x was not
checked, so a move can need changes in the application. The owner set these
values as a public statement of intent while the manufacturer role is not
active ([09-support-period.md](09-support-period.md)).

## Item 8: instructions

### 8(a) Measures at first use and during the lifetime

1. Install the package from nuget.org: `dotnet add package DevOnBike.Heimdall`.
2. For a release made with the new pipeline, you can check the package file
   against its checksum and its build provenance:
   [evidence/README.md](evidence/README.md), section 4. No such release exists
   yet.
3. Use the implementations that the documentation marks as recommended:
   `DefaultRandom`, `Argon2idPasswordHasher` (`AGENTS.md`, "Layout";
   `Sources/Main/Hashing/README.md`).
4. Keep keys in a key store of the application and pass them as `ISecret`.
5. Read item 5 for the functions that you use.
6. Keep the package, the .NET runtime and the operating system up to date
   (8(c)).

### 8(b) How changes can affect the security of data

Where the user reads this for a version: `CHANGELOG.md`, section "Read
before you update" of that version (kept since commit `7b4204e`; 11.2.0 is
its first entry, and nothing was kept for 11.1.0 and earlier). The release
notes of the package name the three largest changes and link to it. The
points below are the conditions that hold across versions.

- **Options of the password hashers.** New records use the current options;
  stored records are verified against the bounds
  (`MinIterationsOnVerify`, `MaxIterationsOnVerify` and the Argon2id bounds).
  If you tighten a bound, older records outside it no longer verify.
- **`EmailFpe` and `normalizeHostCase`.** The setting is part of how a value
  was encrypted. Data encrypted with one setting must be decrypted with the
  same setting (`Sources/Main/FormatPreservingEncryption/EmailFpe.cs`).
- **Keys.** Data encrypted under a key is lost when the key is lost. The
  library keeps no copy.
- **Validation options.** Each option of `PdfValidationOptions` that starts
  with `Allow` makes validation accept more. Its documentation comment says
  what is accepted and when the option is meant to be used.
- **Wire formats.** Both implementations of an algorithm read each other's
  output. The formats have no version mark; a versioned format is queued for
  a future major version (`docs/hardening-plan.md`, queued items).
- **Hybrid encryption, from 11.1.0 or earlier to 11.2.0.** The key
  derivation of `HybridEncryptor`/`HybridDecryptor` and of
  `PqcEnvelopedCryptoService` changed in 11.2.0 (item 5, point 18). Data
  written by 11.2.0 cannot be read by an earlier version: an application
  that goes back to an earlier version loses access to what 11.2.0 wrote.
  Data written by an earlier version is read by 11.2.0 unless the caller
  passes `acceptLegacyKeyDerivation: false`; with that setting, earlier data
  that was not encrypted again can no longer be read. The format has no
  version mark: the reader tries the new derivation first and then, if
  allowed, the earlier one. Order of an update: the readers first, then the
  writers. A subclass of `PqcEnvelopedCryptoService` written before 11.2.0
  must follow the contract of item 5, point 18, before it can read what
  11.2.0 writes. Earlier ciphertexts in the tests
  (`Tests/Pqc/HybridLegacyVectors.cs`) are output of the code before the
  change, and `Tests/Pqc/HybridKeyBindingTests.cs` pins that they stay
  readable.

### 8(c) How to install security updates

A library does not update itself. The integrator updates the package version
in the application and releases the application again.

1. To learn about a fix: watch the security advisories and the releases of
   `https://github.com/DevOnBike/Security`. A vulnerable version is marked as
   deprecated on nuget.org
   ([07-vulnerability-handling.md](07-vulnerability-handling.md), section 5).
   What a version changes is in `CHANGELOG.md`, section "Security" of that
   version, and in short in the release notes that nuget.org shows.
2. To find a known vulnerable version in an application:
   `dotnet list package --vulnerable --include-transitive`.
3. To update: `dotnet add package DevOnBike.Heimdall` installs the latest
   version; or set the version in the project file.

No advisory is published (read on 2027-01-01), and no version is marked as
deprecated on nuget.org, so a user learns about the fixes of 11.2.0 only
from the changelog, the release notes and the release page. Corrected on
2027-01-01: the changelog and the release notes of 11.2.0 are published with
the version, which is released since 2026-12-22.

State on 2027-01-02 for the next version, 11.3.0 (not released; this part of
it is uncommitted on 2027-01-02). The fixes of the register entries
HEIM-2027-001 to HEIM-2027-003 are in that version and in no other. For an
application whose code names `SafeByteArray` or `SafeByteSpan`, step 3 is
then not enough: the code needs `using DevOnBike.Heimdall.Primitives;` and a
new compile before the update builds ("Status of this file"). An application
that does not name the two types updates as the steps say. Calls that 11.3.0
refuses and 11.2.0 accepted are listed in `CHANGELOG.md`, section 11.3.0,
"Read before you update".

Added later on 2027-01-02: that list grew by three points (a large key or a
key of another type in PDF validation and in the time-stamp clients, the
content type of a PDF signature, the type of the ephemeral key in hybrid
decryption; "Status of this file"). The fixes of the register entries
HEIM-2027-004 and HEIM-2027-005 are in 11.3.0 and in no other version. A
user who validates documents that are signed with an RSA key above 8192
bits gets "not valid" after the update, and no option brings the earlier
answer back.

Added later still on 2027-01-02: the list has one more point, a signature
that carries content of its own, and the point on keys also names an EC
key that does not name its curve. The fix of register entry HEIM-2027-006
is in 11.3.0 and in no other version.

### 8(d) Secure decommissioning; removal of user data

Remove the package reference from the application. The library stores no data,
no settings and no keys, so nothing of it stays on the system. Its temporary
files (a spool file for a non-seekable PDF input, a temporary output file) are
deleted when the signing operation ends
([02-risk-assessment.md](02-risk-assessment.md), row B3-1). Data that the
application encrypted with the library stays where the application stored it:
to make it unreadable, destroy the keys in the application's key store.

### 8(e) How to turn off automatic security updates

Not applicable. The product has no automatic update
([03-annex-I-mapping.md](03-annex-I-mapping.md), Part I, point (2)(c)).

### 8(f) Information for integration into other products

| Need of the integrator | Where it is |
| --- | --- |
| Risks of the component and their treatment | [02-risk-assessment.md](02-risk-assessment.md) |
| Status of each requirement of Annex I for the component | [03-annex-I-mapping.md](03-annex-I-mapping.md) |
| Components inside the library (SBOM) | Item 9 |
| How vulnerabilities are handled, and the support period | [07-vulnerability-handling.md](07-vulnerability-handling.md), [09-support-period.md](09-support-period.md), `SECURITY.md` |
| Index of the documentation | [04-technical-documentation.md](04-technical-documentation.md), [README.md](README.md) |
| Conditions of use | Item 5 |

The library carries no CE marking and no declaration of conformity. An
integrator who needs due diligence for this component (Art. 13(5)) must rely on
the documents above and on its own checks.

## Item 9: where the SBOM can be accessed

From the first release made with the new pipeline, 11.2.0: the files
`sbom-net10.0.cdx.json` and `sbom-net11.0.cdx.json` among the assets of the
GitHub release `v<version>` ([evidence/README.md](evidence/README.md),
section 2). For 11.2.0 they are at
`https://github.com/DevOnBike/Security/releases/tag/v11.2.0` (read on
2027-01-01). No SBOM exists for the versions before 11.2.0.

## Gaps of this file

- Item 1: the address is a city only; a full postal address is missing. The
  name and the legal form are the owner's statements and were not verified.
- Item 5, corrected on 2027-01-01: the changes behind points 2 and 6, the
  documentation comments for points 1, 6, 7, 9 and 14 (commit `49fa812`) and
  point 18 (commits `886797c` and `d00ce82`) are released in 11.2.0. The
  condition of point 18 on a key derivation function of the caller is not in
  the documentation comments, in `README.md` or in `CHANGELOG.md`. The
  release notes for 11.2.0 (`CHANGELOG.md`, `PackageReleaseNotes`; commit
  `7b4204e`) are published with the release. Not in this file: the limits
  and defaults that the fixes of HEIM-2027-001 to HEIM-2027-003 change in
  11.3.0, which is not released (see "Status of this file"). Also not in
  the items, since 2027-01-02: the change of namespace of `SafeByteArray`
  and `SafeByteSpan` in 11.3.0 (item 8 has it only as a dated note under
  8(c)), and the limits of the new classes `SecretVault`
  and `SealedSecret` (item 5 has no point for them; point 17 describes
  11.2.0). Also not in the items, since later that day: the key bounds,
  the content type rule and the rule on the ephemeral key that the fixes of
  2027-01-02 add, and the limit of a visible signature with
  `InvariantGlobalization` ("Status of this file" has all four as dated
  notes). Item 5 also has no point that tells a user of the released
  11.2.0 about register entry HEIM-2027-006. The
  conditions do not cover the seven
  deferred findings of the key and signature tests
  ([02-risk-assessment.md](02-risk-assessment.md), section 6.24;
  `docs/hardening-plan.md`): the owner has not decided which of them becomes
  a condition of use.
- Item 6: no declaration exists.
- Item 7, corrected on 2027-01-01: 11.2.0, which users of 10.x are sent to,
  is on nuget.org since 2026-12-22; it was published about five minutes
  after the merge. The 10.x versions are not marked as deprecated on
  nuget.org, although `SECURITY.md` named the release of 11.2.0 as the
  moment for it. On 2027-01-01 the version that users are sent to has known
  findings of its own (register entries HEIM-2027-001 to HEIM-2027-003),
  and their fixes are not released.
- The file is in the repository, not inside the package. The package readme
  links to it; the file is on the default branch since 2026-12-22 (the link
  was not opened for this file).
- Language: English only (owner's decision of 2026-12-22; the users are
  software developers). Art. 13(18) asks for a language that users and market
  surveillance authorities understand easily, so an authority of a Member
  State can ask for its language. No translation exists.
