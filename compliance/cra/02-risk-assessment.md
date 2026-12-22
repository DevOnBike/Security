# 02 Risk assessment

Task T6 of [CRA-TASK.md](CRA-TASK.md). This file is the cybersecurity risk
assessment of the library `DevOnBike.Heimdall`: assets, trust boundaries,
threats for each boundary (STRIDE), a risk rating and the treatment, each linked
to code or configuration. The requirement it answers is Art. 13(2) and 13(3) of
Regulation (EU) 2024/2847 ("the regulation").

Status of this file:

- It is a voluntary record. The owner decided on 2026-12-22 that the publisher
  is not treated as the manufacturer today and that this folder is prepared for
  that role ([01-scope-and-role.md](01-scope-and-role.md), sections 4.9 and 7).
- It is not a statement of conformity. The status of each requirement of
  Annex I is the subject of task T7.
- The ratings in sections 6 and 7 are a proposal made from the code and the
  tests. TODO(owner): Confirm or change the ratings and decide on each risk in
  section 8 that is marked "open".

What was assessed: the source on branch `cra-file` at commit `94d273c`
(package version 11.2.0, not released). Rows P8-2 and P16-1 were updated on
2026-12-22 after the fix that this assessment led to (section 11). The versions on nuget.org are older:
see risk C-1 in section 6.1.

Requirements are named by article or annex number and a short label; the
wording of the legal text is not reproduced.

## 1. Method

1. The trust boundaries are the rows P1 to P17 of
   [00-inventory.md](00-inventory.md), section 5, plus the boundaries B1 to B9
   that follow from its sections 2, 3 and 4 (network, files, memory, random
   numbers, components, pipeline, repository, distribution).
2. For each boundary the threats are named with STRIDE: **S**poofing,
   **T**ampering, **R**epudiation, **I**nformation disclosure, **D**enial of
   service, **E**levation of privilege.
3. Each threat gets a likelihood and an impact *without* the treatment, a risk
   from the matrix below, the treatment with its evidence, and the residual
   risk *with* the treatment as it is on the assessed commit.

The library has no process, no data and no users of its own. Impact therefore
means the impact on an application that uses the library as documented.

| Likelihood | Meaning |
| --- | --- |
| Low | Needs a position that is rarely available (local access, access to stored records, a break of an algorithm), or a use outside the documented one. |
| Medium | An attacker who can send input to an application that uses the feature can try it; success needs specific conditions. |
| High | Any attacker who can send input to such an application succeeds with little effort. |

| Impact | Meaning |
| --- | --- |
| Low | A single operation fails with an error; no data is exposed or changed. |
| Medium | A service stops for a time, or data of limited sensitivity is exposed or changed. |
| High | Keys or protected data are exposed, a forged signature or document is accepted as genuine, or a malicious package reaches users. |

| Risk | Impact Low | Impact Medium | Impact High |
| --- | --- | --- | --- |
| **Likelihood Low** | Low | Low | Medium |
| **Likelihood Medium** | Low | Medium | High |
| **Likelihood High** | Medium | High | High |

Treatment words: **reduce** (a control in the product or the pipeline),
**transfer** (the integrator must act; the condition has to be in the user
information), **accept** (no further action; the owner's decision), **open**
(no decision yet).

A test is named as evidence only where its name or body was read for this
file. "Not pinned by a test" means no such test was found; it does not mean the
behaviour is wrong.

## 2. Intended purpose and conditions of use

Basis: Art. 13(3) (intended purpose, reasonably foreseeable use, conditions of
use).

| Topic | Content | Source |
| --- | --- | --- |
| Intended purpose | A set of cryptographic building blocks for .NET applications: authenticated encryption, key wrapping and derivation, format-preserving encryption, password hashing, post-quantum and classical signatures and key encapsulation, PDF signing and signature validation, random numbers. | `Sources/Main/Main.csproj` (package description), `README.md`, `AGENTS.md` ("Layout") |
| Form | A NuGet package with managed code for `net10.0` and `net11.0`. It runs inside the process of the application, with that process's rights. | [00-inventory.md](00-inventory.md), section 1 |
| Operational environment | Any environment where the .NET runtime runs: servers, desktops, containers. Tests run on Linux and Windows; the macOS job is switched off since 2026-12-22. | `.github/workflows/build.yml` |
| Users | Software developers who integrate the library ("integrators"). There is no end-user interface. | n/a |
| Reasonably foreseeable use | Server applications that sign or validate PDF files received from third parties; verification of password records from a database; decryption of data received over a network or read from storage. In each case input from an untrusted party reaches the library. | `AGENTS.md` ("Untrusted input is a threat model") |
| Reasonably foreseeable misuse | Use of the validator's `IsValid` as proof of *who* signed without certificate chain validation; one key for more messages than the documented limit; loss of the updated key of a stateful signature scheme; format-preserving encryption of very small domains; a key shared between contexts without associated data. | Risks P2-3, P8-4, P14-1, P7-1, P8-3 below |
| Expected lifetime of use | Five years for each major version line, by the owner's decision. | [09-support-period.md](09-support-period.md) |

## 3. Assets

| # | Asset | Why it matters | Where it lives |
| --- | --- | --- | --- |
| A1 | Secret keys and private keys of the application | Their exposure breaks confidentiality and lets an attacker sign | Supplied by the caller (`ISecret`, DER in `AsymmetricPrivateKey.Content`, `X509Certificate2`); copied into temporary buffers (`Sources/Main/SafeByteArray.cs`) |
| A2 | Plaintext that the application protects | Confidentiality and integrity of the application's data | Caller's memory; arguments and results of the library |
| A3 | Passwords and stored password records | Exposure or a weak record enables account takeover | Caller's memory and storage; `Sources/Main/Hashing/` |
| A4 | The verdict of a verification (`VerifySignature`, `Verify`, `PdfSignatureInfo.IsValid`) | A wrong "valid" lets a forged document, signature or password pass | Return values of the library |
| A5 | Signed documents and signatures produced by the library | A damaged or misleading output harms the signer | Output of `IPdfSigner`, `ISigner`, `IStatefulSigner` |
| A6 | State of a stateful signature key (HSS/LMS) | Reuse of a one-time key permits forgery | Caller's storage; `StatefulSignatureResult.UpdatedPrivateKey` |
| A7 | Availability of the application that calls the library | Hostile input must not exhaust memory, processor time or disk | Process of the application |
| A8 | The network position of the application | A document must not make the application contact addresses the attacker selects | Process of the application |
| A9 | Integrity and authenticity of the released package | Users install what nuget.org serves | Build and release pipeline, nuget.org |
| A10 | The source repository and the maintainer's accounts | Control of them is control of A9 | GitHub repository `DevOnBike/Security`, nuget.org account |
| A11 | Information about unfixed vulnerabilities | Early publication helps attackers | Private GitHub advisories; [registers/vulnerabilities.md](registers/vulnerabilities.md) |

## 4. Actors and assumptions

| Actor | Capability assumed |
| --- | --- |
| Remote party without credentials | Supplies every byte of a document, ciphertext, signature, key or record that the application passes to the library. |
| On-path attacker | Reads and changes traffic between the application and a time-stamping authority, or between the operating system and certificate or revocation servers. |
| Party with write access to the application's storage | Changes stored password records, wrapped keys or ciphertexts. |
| Local user on the same machine | Reads files in shared directories; cannot read the memory of the process. |
| Supply-chain attacker | Publishes a malicious version of a dependency or of a GitHub Action, or takes over a maintainer account. |
| Integrator | Not hostile, but can configure or use the library wrongly. |

Assumptions (conditions of use). The assessment does not hold where one of them
fails:

- The .NET runtime, the operating system and its trust store are not
  compromised.
- An attacker cannot read the memory of the process.
- The integrator keeps keys in a suitable store; the library stores no key.
- The algorithms are used within their published limits.

Out of scope: side channels of the runtime and of Bouncy Castle (timing, cache,
power), and the security of the application that calls the library.

## 5. Trust boundaries

| # | Boundary | From T1 |
| --- | --- | --- |
| P1 to P17 | Data from outside that the library parses | [00-inventory.md](00-inventory.md), section 5 |
| B1 | Outbound network: time-stamping authority | Section 4.1 (same data flow as P4) |
| B2 | Outbound network: certificate chain building by the operating system | Section 4.1 |
| B3 | Files the library writes | Section 4.4 |
| B4 | Key material in the memory of the process | Section 4.3 |
| B5 | Random number generation | Section 4.2 |
| B6 | Third-party components | Section 3 |
| B7 | Build and release pipeline | Section 2 |
| B8 | Repository and maintainer accounts | Sections 2.3 and 4.3 |
| B9 | Distribution of fixes to users | Section 1; [07-vulnerability-handling.md](07-vulnerability-handling.md) |

Two rows of the inventory are out of date for the assessed commit, because the
branches it names were merged into `cra-file`: for P7 the e-mail address is now
split by `EmailFpe.Split` (`Sources/Main/FormatPreservingEncryption/EmailFpe.cs`),
not by `System.Net.Mail.MailAddress`; for P17 the hasher options now have
`Validate` methods.

## 6. Threats, ratings and treatment

Columns: **L** likelihood and **I** impact without the treatment, **Risk** from
the matrix, then the treatment with evidence, then the residual risk on the
assessed commit. Paths are relative to the repository root; `HostileInputTests`
is `Tests/PdfSigning/HostileInputTests.cs`.

### 6.1 Current state of the released versions

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| C-1 | The versions on nuget.org contain known weaknesses that are fixed only on this branch: HEIM-2026-001 (PDF signing and validation, version 11.1.0) and HEIM-2026-002 (password hashers and `EmailFpe`, 11.1.0 and earlier, including the 10.x line). They are described on public branches. | S, T, D | Medium | High | High | Reduce: the fixes and their tests are on this branch ([registers/vulnerabilities.md](registers/vulnerabilities.md), `docs/hardening-plan.md`). Not done: release of 11.2.0; a 10.x version with the fixes; scoring and advisories. | **High** until 11.2.0 is released. For the 10.x line it stays High until a fixed 10.x version exists. Open (owner). |
| C-2 | 19 open code scanning alerts on `master` (3 CodeQL, 16 DevSkim) were counted but not assessed. | Unknown | Not rated | Not rated | Not rated | Open: review by the owner ([00-inventory.md](00-inventory.md), section 6.3). | Not rated. An unassessed finding is not evidence of safety. |

### 6.2 P1 PDF document to sign

Code: `Sources/Main/PdfSigning/AbstractPdfSigner.cs`, `PdfStructure.cs`,
`PdfScanner.cs`, `PdfStreamDecoder.cs`, `PdfBytes.cs`, `PdfLimits.cs`.

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P1-1 | A crafted document exhausts memory or processor time: deep nesting, a stream that inflates to a huge size, a count or length that lies, an object that is parsed again for each reference. | D | High | Medium | High | Reduce: fixed limits in `PdfLimits.cs` (nesting 64; 64 MiB per decoded stream; 128 MiB decoded per document; 64 MiB raw stream; 4 000 000 cross-reference entries; 20 000 cached objects), applied in `PdfScanner.cs` (`MaxNesting`), `PdfStreamDecoder.cs` (`MaxDecodedStream`) and `PdfStructure.cs` (`MaxDecodedTotal`, `MaxRawStream`, `MaxXrefEntries`, `MaxCachedObjects`). Tests in `HostileInputTests`: `Sign_Should_RejectDeeplyNestedArrays`, `Decoder_Should_RejectAbsurdPredictorParameters`, `Structure_Should_RejectAnObjectStreamThatInflatesBeyondTheLimit`, `Structure_Should_ChargeAllStructuralStreamsAgainstOneBudget`, `Structure_Should_RejectMoreCrossReferenceEntriesThanTheLimit`, and the two damage tests (P1-2), which also have a time bound. | Low. The limits are constants for one document; an application that signs many documents at once needs its own quota. Offsets are `int`, so files above 2 GB are not supported. |
| P1-2 | A malformed document makes the signer throw an exception type the caller does not expect, and the application stops. | D | High | Low | Medium | Reduce: the documented types are `FormatException` and `NotSupportedException`. `EveryByteDamaged_Should_BeHandledCleanly` and `RandomDamage_Should_AlwaysBeHandledCleanly` (seed 20261220, 250 rounds) call `Sign` on damaged documents and fail on any other type (`AssertWellBehaved`). | Low. The damage tests call `MicrosoftPdfSigner` only; the parser is shared code in `AbstractPdfSigner`. |
| P1-3 | The signing step damages the document or an existing signature, or signs a document that must not be changed: a trailer whose `/Size` lies, a document certified with DocMDP level 1, an encrypted document. | T | Medium | High | High | Reduce: the signature is an incremental update; the original bytes are copied unchanged. `Sign_Should_NotOverwriteObjects_WhenTheTrailerSizeLies`; certified documents are refused (`AbstractPdfSigner.cs`, "DocMDP level 1"; `Sign_Should_RefuseDocumentsCertifiedAtLevelOne_HoweverTheyAreWritten`); encrypted documents are refused (`PdfStructure.cs`, check of `/Encrypt` in the trailer). | Low. |
| P1-4 | The signer signs content that the person did not see: the library signs the bytes it is given and does not render them. | S, R | Medium | High | High | Transfer: the application decides what is shown to the signer before it calls `Sign`. The library has no control for this. | Medium. The condition is not yet stated in user information (T8, `05-user-information.md`). |
| P1-5 | Text from the application's users (reason, location, contact, field name, appearance text) breaks out of a PDF string and adds objects to the signed file. | T | Medium | Medium | Medium | Reduce: `AbstractPdfSigner.PdfString` writes non-ASCII text as a hexadecimal string and escapes literal strings; `PdfSigningOptions.Validate` and `PdfSignatureAppearance.Validate` reject field names with a dot and absurd rectangles (`Options_Should_RejectDottedFieldNamesAndAbsurdRectangles`); `Tests/PdfSigning/PdfSignerTests.cs` (`Sign_Should_HandleTextThatNeedsEscaping`); `Tests/PdfSigning/VisibleSignatureTests.cs` (`Text_Should_BeFoldedIntoWinAnsi`). | Low. |

### 6.3 P2 PDF document to validate

Code: `Sources/Main/PdfSigning/AbstractPdfSignatureValidator.cs`,
`PdfValidationOptions.cs`, `PdfSignatureInfo.cs`, and the parser of P1.

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P2-1 | A crafted document exhausts memory or processor time during validation. | D | High | Medium | High | Reduce: the limits of P1-1, plus at most 100 signatures (`PdfLimits.MaxSignatures`, checked in `ValidateDocument`). Tests: `Validate_Should_RejectDeeplyNestedArrays`, `Validate_Should_RejectDeeplyNestedDictionaries`, `Validate_Should_NotChokeOnAnAbsurdStreamLength`, `Validate_Should_RejectAnObjectStreamThatDeclaresMoreObjectsThanItCanHold`, `Validate_Should_NotReparseTheSameObjectForEveryReference`, `Validate_Should_RefuseAnAbsurdNumberOfSignatures`, `Validate_Should_NotLetOneFieldTreeBeWalkedOverAndOverAgain`. | Medium. Validation holds the whole document in memory, and `Validate(Stream)` copies the stream without a size limit. The application must limit the size of what it accepts. Streaming validation is queued (`docs/hardening-plan.md`). |
| P2-2 | A forged "valid" verdict: content appended after the last signature, a signature that does not cover the file, data hidden after the CMS inside `/Contents`, or a throw-away signature that covers an appended revision. | S, T | High | High | High | Reduce: `ApplyDocumentPolicy` reports a signature as invalid when unsigned data follows the last signature, and lets only an *acceptable* signature vouch for the tail. Tests: `Validate_Should_NotAcceptARevisionAppendedAfterTheLastSignature`, `Validate_Should_NotLetAThrowawaySignatureVouchForAppendedContent`, `Validate_Should_RejectDataAfterTheCmsInsideContents`, `Validate_Should_LetCallersRequireThatTheSignatureCoversTheWholeFile`, `Validate_Should_AcceptAppendedRevisions_OnlyWhenTheCallerAsksFor`. | Medium. A revision that a later valid signature covers is accepted, and what it changed is not evaluated (DocMDP and FieldMDP are not evaluated). This is documented on `PdfValidationOptions.RequireWholeDocumentCoverage` and `PdfSignatureInfo.IsValid`; the evaluation is queued. |
| P2-3 | The application treats `IsValid` as proof of the signer's identity. With the default options the validator checks integrity and the signer binding only, so a signature made with any self-made certificate is reported as valid. | S | High | High | High | Transfer, with reduction: chain validation is an option (`ValidateCertificateChain`, `TrustedCertificates`); the documentation of the option says that without it the result says nothing about who signed. The purpose check and the weak-algorithm check are on by default (P3). | Medium. The safe result needs an action of the integrator; the default checks integrity only. Open (owner): keep the default and state it in the user information, or change it in a major version. Relevant for Annex I, Part I, point (2)(b) in T7. |
| P2-4 | A signature made with a revoked certificate is accepted. | S | Medium | High | High | Transfer: `RevocationMode` is an option; the default is `NoCheck`, which avoids network access (B2). Long-term validation data (PAdES-B-LT) is queued. | Medium. Same reasoning as P2-3. |
| P2-5 | A malformed document makes the validator throw an undocumented exception type, or the two validators disagree. | D, T | High | Low | Medium | Reduce: `Validate` converts arithmetic and lookup failures into `FormatException` (`AbstractPdfSignatureValidator.cs`, `Validate(byte[], …)`); both damage tests run both validators; `ParseDate_Should_RejectNonAsciiDigits_WithoutThrowing`; `Validate_Should_NotThrow_ForAMalformedCertificateExtension_AndAgreeAcrossValidators`. | Low. |

### 6.4 P3 CMS signature and certificates inside a PDF

Code: `MicrosoftPdfSignatureValidator.cs`, `BouncyCastlePdfSignatureValidator.cs`,
`AbstractPdfSignatureValidator.cs` (all in `Sources/Main/PdfSigning/`).

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P3-1 | A signature made with a weak algorithm (SHA-1 or MD5 digest, RSA key below 2048 bits, EC key below 224 bits) is accepted. | S, T | Medium | High | High | Reduce: rejected unless `AllowWeakAlgorithms` is set (`WeakAlgorithm` in `AbstractPdfSignatureValidator.cs`); `Validate_Should_RejectWeakAlgorithmsUnlessAllowed`; `ValidationOptions_Should_BeSafeByDefault`. | Low. |
| P3-2 | A certificate issued for another purpose, for example a TLS server certificate, passes as a document signer. | S | Medium | High | High | Reduce: key usage and extended key usage are checked unless `AllowAnyCertificatePurpose` is set (`PurposeError`); `Validate_Should_CheckThePurposeOfTheSignerCertificate`. | Low. |
| P3-3 | The CMS verifies with a certificate other than the one the signed attributes name. | S | Medium | High | High | Reduce: `MatchesSigningCertificate` compares the certificate hash with `CryptographicOperations.FixedTimeEquals`; `Validate_Should_RequireSigningCertificateAttribute_ForCades_ButNotForPlainPkcs7`. | Low. For the `adbe.pkcs7.detached` format the attribute is not required. |
| P3-4 | A malformed ASN.1 structure exploits a defect of a decoder (.NET `System.Security.Cryptography.Pkcs`, Bouncy Castle) or stops the application. | D, T | Medium | Medium | Medium | Reduce: decoder errors are caught and reported as an invalid signature (`catch` blocks in `ValidateOne` and in the two validators); the components are tracked and updated (B6). | Low for exceptions. A defect inside a third-party decoder is covered by B6 only. |

### 6.5 P4 and B1 Response of a time-stamping authority

Code: `Sources/Main/PdfSigning/AbstractTimestampClient.cs`,
`MicrosoftTimestampClient.cs`, `BouncyCastleTimestampClient.cs`. The feature is
off unless the caller sets `PdfSigningOptions.TimestampClient`; the URL comes
from the caller, never from a document.

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P4-1 | A very large or very slow response exhausts memory or blocks the signing operation. | D | Medium | Medium | Medium | Reduce: responses above 1 MiB are refused (`MaxResponseLength`, `ReadLimited`); the built-in `HttpClient` has a 30 second timeout. | Low. A client that the caller supplies has the caller's timeout. |
| P4-2 | A replayed response, or a token for another digest, is embedded. | S, T | Medium | Medium | Medium | Reduce: status, nonce and message imprint are checked against the request (`DecodeResponse` in both clients); `Tests/PdfSigning/PdfTimestampTests.cs`: `Client_Should_RejectInvalidAnswers`, `Client_Should_SendTheRequestedPolicyAndImprint`, `Sign_Should_PropagateAuthorityFailure_AndNeverReturnAnUnstampedDocument`. | Low. |
| P4-3 | The connection to the authority uses plain `http`, and the client code contains no check that the authority's certificate is trusted. An on-path attacker can answer with a token of its own authority, which the signer then embeds. | S, T | Low | Medium | Low | Transfer: the integrator selects the URL and can use `https`. A validator with chain validation on rejects such a token (P5-1). | Low. Open (owner): accept, or refuse `http` and check the authority at signing time in a later version. |
| P4-4 | The authority learns about the signed document. | I | Low | Low | Low | Reduce: only the digest of the signature value leaves the process (`AbstractPdfSigner.GetSignatureValue`). | Low. |

### 6.6 P5 Time-stamp token inside a validated signature

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P5-1 | A forged token, or a token copied from another signature, moves the verification time into the past so that an expired certificate passes. | S, T | Medium | High | High | Reduce: the token must match the signature it stamps, and with chain validation on, the chain of the authority's certificate is built too; the time of the token is used only when the token is valid (`ValidateOne` in `AbstractPdfSignatureValidator.cs`, variables `stampChain` and `time`). Tests: `Validate_Should_CheckTimestampAuthorityChain`, `Validate_Should_RejectTimestampTakenFromAnotherSignature`. | Low. Revocation of the authority's certificate follows P2-4. |
| P5-2 | A malformed token stops the validator. | D | Medium | Low | Low | Reduce: the decoders return an error result (`Rfc3161TimestampToken.TryDecode` in `MicrosoftPdfSignatureValidator.cs`; `try`/`catch` around `TimeStampToken` in `BouncyCastlePdfSignatureValidator.cs`). | Low. |

### 6.7 P6 Stored password record

Code: `Sources/Main/Hashing/Pbkdf2PasswordHasher.cs`,
`Argon2idPasswordHasher.cs`, `PasswordHasherOptions.cs`,
`Argon2PasswordHasherOptions.cs`. Tests: `Tests/Hashing/HostileRecordTests.cs`
(21 tests), `Pbkdf2PasswordHasherTests.cs`, `Argon2idPasswordHasherTests.cs`.

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P6-1 | A record with huge cost parameters or lengths makes one verification use excessive processor time or memory. | D | Medium | Medium | Medium | Reduce: `Verify` rejects iteration counts outside `[MinIterationsOnVerify, MaxIterationsOnVerify]` and salt and hash lengths above `MaxSaltSizeOnVerify` and `MaxHashSizeOnVerify` (default 64 bytes each); Argon2id bounds memory, passes and parallelism (`EffectiveMaxMemoryKb`, `EffectiveMaxIterations`, `EffectiveMaxParallelism`, hard limits 1 GiB, 64 and 64). `HostileRecordTests.cs`. | Low. The PBKDF2 default upper bound is 10 000 000 iterations, about 17 times the default cost of 600 000. |
| P6-2 | A record with a very low cost is accepted (downgrade), which makes an offline attack on a leaked record cheaper. | T | Low | High | Medium | Reduce: the lower bounds above. The PBKDF2 default lower bound is 1 000 iterations, kept for old records; the option's documentation tells the integrator to raise it and to rehash on login. | Medium. The library has no function that tells the caller that a record needs a rehash (no such member in `Sources/Main/Hashing/`). Transfer to the integrator. |
| P6-3 | Timing of the comparison reveals part of the hash. | I | Low | Medium | Low | Reduce: `CryptographicOperations.FixedTimeEquals` in both `Verify` methods. | Low. |
| P6-4 | A malformed record throws instead of returning `false`. | D | Medium | Low | Low | Reduce: `Verify` catches `FormatException` and `ArgumentException` only and returns `false`. `HostileRecordTests.cs`. | Low. |

### 6.8 P7 Text for format-preserving encryption

Code: `Sources/Main/FormatPreservingEncryption/AbstractFormatPreservingEncryption.cs`,
`EmailFpe.cs`, `CreditCardFpe.cs`. Tests:
`Tests/FormatPreservingEncryption/FpeTests.cs` (NIST FF1 samples),
`EmailFpeTests.cs`.

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P7-1 | A small input domain allows a guess or a table attack on the ciphertext. | I | Medium | Medium | Medium | Reduce: inputs with fewer than 1 000 000 possible values are rejected (`AbstractFormatPreservingEncryption.cs`, minimum length check). | Low for the floor. FF1 is deterministic: equal inputs with an equal tweak give equal outputs. That property belongs to the algorithm; transfer to the integrator. |
| P7-2 | An overlong or malformed e-mail address uses excessive time or is processed wrongly. | D, T | Medium | Low | Low | Reduce: `EmailFpe.Split` limits each part to 1 024 characters and rejects characters that are not allowed. `EmailFpeTests.cs`. | Low. |
| P7-3 | The cipher produces an address that it cannot decrypt, so data is lost. | T | Medium | Medium | Medium | Reduce: fixed in stage 2 of `docs/hardening-plan.md` (HEIM-2026-002); round-trip tests in `EmailFpeTests.cs`. | Low on this branch. See C-1 for the released versions. |

### 6.9 P8 AEAD ciphertext

Code: `Sources/Main/Cryptography/` (`AbstractChaCha20Poly1305.cs`,
`MicrosoftChaCha20Poly1305.cs`, `BouncyCastleChacha20Poly1305.cs`,
`AbstractXChaCha20Poly1305.cs`, `MicrosoftXChaCha20Poly1305.cs`,
`BouncyCastleXChaCha20Poly1305.cs`, `MicrosoftAesGcm.cs`,
`BouncyCastleAesGcm.cs`, `BouncyCastleAesGcmSiv.cs`,
`BouncyCastleAsconAead128.cs`).

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P8-1 | A modified ciphertext, nonce or tag is decrypted. | T | High | High | High | Reduce: every algorithm is authenticated; decryption fails when the tag does not match. Tests: `Tests/Cryptography/CryptographyTests.cs` (`Decrypt_With_Tampered_Ciphertext_…`, `Decrypt_With_Tampered_Nonce_In_Payload_…`, `Decrypt_With_Wrong_Key_…`), `AesGcmTests.cs`, `AesGcmSivTests.cs`, `AsconTests.cs` (`…_Should_Throw_ForTamperedCiphertext`). Known-answer tests: `HChaCha20Tests.cs`, `AesGcmSivTests.cs`. | Low. |
| P8-2 | An input shorter than nonce plus tag gives an undocumented exception. Found by this assessment: `MicrosoftChaCha20Poly1305` threw `OverflowException`, and the two Bouncy Castle ChaCha20 classes an `ArgumentException` with a misleading message. | D | Medium | Low | Low | Reduce: fixed on 2026-12-22. Every AEAD class now throws `ArgumentException` ("Ciphertext too short.") for such an input. `Tests/Cryptography/CryptographyTests.cs`: `Decrypt_Should_Throw_ArgumentException_ForInputShorterThanNonceAndTag` and `Decrypt_Should_ReachTheTagCheck_ForInputOfExactlyNonceAndTag`, for the four ChaCha20 classes; the first test failed for three classes before the fix. | Low. The same check in the AES-GCM, AES-GCM-SIV and Ascon classes is not pinned by a test. The two implementations of one algorithm still report a wrong tag with different exception types. |
| P8-3 | A ciphertext is moved to another context that uses the same key. The AEAD interfaces take no associated data. | T, S | Medium | Medium | Medium | Open: no control in the product. Associated data and a versioned wire format are queued for 12.0 (`docs/hardening-plan.md`). HPKE and `PqcEnvelopedCryptoService` do take associated data. | Medium. Transfer to the integrator until then: one key for one context. |
| P8-4 | More messages are encrypted under one key than a random 96-bit nonce allows, and a nonce repeats. | I, T | Low | High | Medium | Transfer: the limit of about 2^32 messages is documented on `MicrosoftChaCha20Poly1305`, `MicrosoftAesGcm` and `BouncyCastleAesGcm`; `IXChaCha20Poly1305` (192-bit nonce) and `IAesGcmSiv` are the alternatives. The library cannot count messages. | Low, if the integrator follows the documented limit. |

### 6.10 P9 Streaming AEAD container

Code: `Sources/Main/Cryptography/AbstractStreamingAesGcm.cs` (wire format in
its summary). Tests: `Tests/Cryptography/StreamingAesGcmTests.cs`.

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P9-1 | Chunks are reordered, removed or duplicated, or the stream is cut. | T | High | High | High | Reduce: the nonce of each chunk holds its counter and a final-chunk flag (`FillNonce`), and each chunk is authenticated before its plaintext is written. `Decrypt_Should_Throw_ForTamperedByte`, `Decrypt_Should_Throw_ForTruncatedStream`, `Decrypt_Should_Throw_ForWrongKey`, each for both implementations. | Low. |
| P9-2 | The application uses plaintext that `Decrypt` wrote before it found that the stream was cut. | T | Medium | Medium | Medium | Transfer: a cut is found only at the end, so the output of a failed call must be discarded. | Medium. This condition is not stated on `IStreamingAead` (`Sources/Main/Cryptography/Abstractions/IStreamingAead.cs`); it belongs in the user information (T8). |
| P9-3 | The chunk counter overflows and a nonce repeats. | I, T | Low | High | Medium | Reduce: `checked { counter++; }` stops the operation after 2^32 chunks of 64 KiB. | Low. |
| P9-4 | The container has no version or format mark, so a later format cannot be told apart. | T | Low | Low | Low | Open: queued with the versioned wire format (12.0). | Low. |

### 6.11 P10 and P11 Wrapped keys and HPKE

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P10-1 | A modified wrapped key is unwrapped. | T | Medium | High | High | Reduce: AES-KW has an integrity check; `Tests/Cryptography/AesKeyWrapTests.cs` (`Unwrap_Should_Throw_ForTamperedData` for both wrappers, RFC 5649 known-answer test). Code: `Sources/Main/Cryptography/MicrosoftAesKeyWrap.cs`, `BouncyCastleAesKeyWrap.cs`. | Low. The wrappers add no checks of their own; exception types come from the runtime and Bouncy Castle. |
| P11-1 | A modified HPKE ciphertext, or one opened with other associated data, is accepted. | T | Medium | High | High | Reduce: `Sources/Main/Cryptography/MicrosoftHpke.cs` uses the HPKE of .NET 11; `Tests/Cryptography/HpkeTests.cs` (`Open_Should_Fail_ForWrongAssociatedData`, `Seal_Should_ProduceFreshEncapsulatedSecretPerMessage`). | Medium. The runtime API is experimental (`SYSLIB5009`); there is one implementation only, and no known-answer test from RFC 9180 was found in the test file. |

### 6.12 P12 Keys in DER form

Code: `Sources/Main/Cryptography/Contracts/AsymmetricPrivateKey.cs`,
`AsymmetricPublicKey.cs`, and the classes named in the inventory row.

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P12-1 | A malformed key stops the application with an exception of a decoder. | D | Medium | Low | Low | Reduce, partly: the decoders of the runtime and of Bouncy Castle reject malformed input. | Low. The exception types are not unified and not pinned by a hostile-input test. |
| P12-2 | A public key is used where a private key is expected, or the reverse. | T | Low | Medium | Low | Reduce: both contract classes throw `InvalidOperationException` for the wrong kind. | Low. |
| P12-3 | A crafted public key (a point that is not on the curve, or a low-order point) makes a key agreement reveal information about the private key. | I | Low | High | Medium | Reduce: the product relies on the checks of Bouncy Castle (`PublicKeyFactory.CreateKey`, `ECDHBasicAgreement`) and of the runtime (`Sources/Main/PostQuantumCryptography/HybridKeyAgreement.cs`, `PqcEnvelopedCryptoService.cs`). | Medium. Not pinned by a test in this repository; the checks of the components were not verified for this file. |

### 6.13 P13 and P14 Signatures to verify, HSS/LMS

Code: `Sources/Main/PostQuantumCryptography/MlDsaSigner.cs`,
`MicrosoftMlDsaSigner.cs`, `SlhDsaSigner.cs`, `MicrosoftSlhDsaSigner.cs`,
`Ed25519Signer.cs`, `HssSigner.cs`.

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P13-1 | A forged or modified signature, or a signature for other data or another key, is accepted. | S, T | Medium | High | High | Reduce: verification takes the data, the signature and the public key (`ISigner.VerifySignature`). Tests: `Tests/Pqc/MlDsaTests.cs` (`Verify_Should_Fail_ForTamperedData`, `…ForWrongKey`, `…ForTamperedSignature`), `SlhDsaTests.cs` (`Verify_Should_Fail_ForTamperedData`), `Ed25519Tests.cs` (`Verify_Should_Fail_ForTamperedDataSignatureOrKey`, RFC 8032 vectors). | Low. Known-answer vectors for ML-DSA, SLH-DSA and ML-KEM (NIST ACVP) are not pinned; queued. |
| P13-2 | A malformed signature or key throws instead of returning `false`. | D | Medium | Low | Low | Reduce, partly: `HssSigner.VerifySignature` returns `false` for malformed input. | Low. The other signers pass decoder exceptions to the caller; not pinned by a test. |
| P14-1 | A one-time key of HSS/LMS is used twice, because the updated private key was not stored before the signature left (crash, restored backup, two processes). Forgery becomes possible. | S, T | Medium | High | High | Transfer, with reduction: `IStatefulSigner.CreateSignature` returns the updated key (`StatefulSignatureResult.UpdatedPrivateKey`), and the scheme is not offered through the stateless `ISigner` (`AGENTS.md`, HSS/LMS rule). `Tests/Pqc/HssTests.cs` (`CreateSignature_Should_Throw_WhenStateIsExhausted`). | Medium. The library cannot enforce the storage step; it must be a condition in the user information (T8). |

### 6.14 P15 and P16 Hybrid envelopes and CMS EnvelopedData

Code: `Sources/Main/PostQuantumCryptography/PqcEnvelopedCryptoService.cs`,
`HybridEncryptor.cs`, `HybridDecryptor.cs`, `HybridKeyAgreement.cs`,
`MlKemEnvelopedCms.cs`.

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P15-1 | A modified field of an envelope (ciphertext, encapsulation, nonce, tag, wrapped key) is accepted. | T | High | High | High | Reduce: the data key and the data are each protected with AES-GCM; a changed encapsulation gives another key and the tag check fails. Tests: `Tests/Pqc/PqcEnvelopeHybridTests.cs` (`Decrypt_Should_Fail_WhenClassicalEncapsulationTampered`), `HybridEncryptionTests.cs` (`Decrypt_Should_Fail_ForTamperedCiphertext`, `Decrypt_Should_Fail_ForWrongClassicalKey`). | Low. Missing or wrong-length fields give exceptions of the runtime; only the ciphertext length is checked in `HybridDecryptor`. |
| P15-2 | A weakness in one of the two key exchanges, or in how they are combined, exposes the key. | I | Low | High | Medium | Reduce: both shared secrets are concatenated and passed through a key derivation function (`CombineAndDerive`, `HybridEncryptor.DeriveKey`); the classical half uses a fresh ephemeral key for each message (`GenerateEphemeralKeyPair`; `AGENTS.md` rule). | Medium. The derivation uses fixed labels and does not include the encapsulations or public keys; "X-Wing and context strings" is queued in `docs/hardening-plan.md`. No cryptographic review of the construction was made for this file. |
| P15-3 | Temporary keys stay in memory after use. | I | Low | High | Medium | Reduce: `CryptographicOperations.ZeroMemory` in `finally` blocks of `PqcEnvelopedCryptoService`; `SafeByteArray` in `HybridDecryptor`. | See B4-1. |
| P16-1 | A modified CMS `EnvelopedData` is decrypted to altered data, or a malformed one exploits a defect of the decoder. | T, D | Medium | Medium | Medium | Transfer, with reduction: checked on 2026-12-22, the content is encrypted with AES-256-CBC, which is not authenticated. The class now sets that algorithm explicitly and states the limit in its summary (`MlKemEnvelopedCms.cs`). `Tests/Pqc/MlKemEnvelopedCmsTests.cs`: `Encrypt_Should_UseAes256Cbc_OnSupportedPlatforms` and `Decrypt_Should_NotDetectAModifiedEnvelope_OnSupportedPlatforms`, which documents that a changed envelope decrypts without an error. Decoding is done by `System.Security.Cryptography.Pkcs`. | Medium. The envelope gives confidentiality only; the integrator must sign the content when integrity matters (T8, user information). The API is experimental (`SYSLIB5006`). The tests of this class run only on a platform with ML-KEM support in the runtime, which today is the Linux runner of CI. |

### 6.15 P17 Options objects

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P17-1 | The integrator sets values that make hashes unverifiable or very costly, or changes the options object after the hasher was created. | D, T | Medium | Medium | Medium | Reduce: `PasswordHasherOptions.Validate` and `Argon2PasswordHasherOptions.Validate` check ranges and consistency; both hashers call `Validate` in the constructor and again before each hash. `HostileRecordTests.cs`. | Low. A deliberately weak but consistent setting (for example very few iterations) is accepted. |
| P17-2 | The integrator weakens validation without noticing. | S | Low | High | Medium | Reduce: every weaker behaviour of `PdfValidationOptions` needs an explicit opt-in with a documented reason; `ValidationOptions_Should_BeSafeByDefault` pins the defaults. | Low, except the integrity-only default described in P2-3. |
| P17-3 | Invalid signing options produce a broken document. | T | Medium | Low | Low | Reduce: `PdfSigningOptions.Validate`, `PdfSignatureAppearance.Validate`, called in `AbstractPdfSigner` before any output. | Low. |

### 6.16 B2 Certificate chain building by the operating system

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| B2-1 | A document makes the validating server contact addresses of the attacker's choice (issuer certificates, revocation data), which exposes the server's network position or delays validation. | I, D | High | Medium | High | Reduce: `BuildChain` sets `DisableCertificateDownloads` unless `AllowCertificateDownloads` is set; `RevocationMode` defaults to `NoCheck`; `UrlRetrievalTimeout` defaults to 10 seconds; chain building itself is off by default. `ValidationOptions_Should_BeSafeByDefault`. | Low with the defaults. When the integrator turns on online revocation or downloads, the addresses come from certificates inside the document; that is the integrator's decision. |

### 6.17 B3 Files the library writes

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| B3-1 | Another local user reads or replaces the spool file or the temporary output file of a signing operation. | I, T | Low | Medium | Low | Reduce: `CreateTemporaryFile` in `AbstractPdfSigner.cs` creates the files for the owner only on Unix (`UnixCreateMode`), the spool file has a random name and `DeleteOnClose`, and the output is written next to the target and then moved over it; the mode of the original is kept (`SignInPlace_Should_KeepThePermissionsOfTheOriginalFile`). | Low. On Windows the files take the access rights of their directory. |

### 6.18 B4 Key material in memory

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| B4-1 | Key material stays in memory after use and is exposed by a memory dump, a swap file or another defect of the application. | I | Low | High | Medium | Reduce: keys are filled into buffers on the pinned object heap that are zeroed on dispose (`Sources/Main/SafeByteArray.cs`, `SafeByteSpan.cs`); the library stores no key; `Tests/SafeMemoryTests.cs`. | Medium. Copies outside the library's control stay: the caller's `ISecret`, key objects inside Bouncy Castle and the runtime, private keys held as DER in `AsymmetricPrivateKey.Content`, and passwords passed as `string`. Accept as a limit of a managed runtime, on the owner's confirmation. |

### 6.19 B5 Random numbers

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| B5-1 | Weak or repeated random values give predictable keys or a repeated nonce. | I, T | Low | High | Medium | Reduce: `DefaultRandom` uses `System.Security.Cryptography.RandomNumberGenerator`; `BouncyCastleRandom` uses an SP 800-90A generator (`Sources/Main/Randomization/RecommendedSecureRandom.cs`). | Low. `IRandom` can be replaced by the integrator. `BouncyCastleRandom` has no test: the coverage report of run 51131762766 shows 0 % for it and 41.4 % for the `Randomization` folder. |

### 6.20 B6 Third-party components

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| B6-1 | A dependency of the released library (Bouncy Castle, the Microsoft packages) has a known vulnerability, and a release ships with it. | T, I, D | Medium | High | High | Reduce: versions only in `Directory.Packages.props`; the evidence workflow scans the solution and stops a release when the released library has a vulnerable dependency (`.github/workflows/cra-evidence.yml`, step "Scan dependencies for known vulnerabilities"); weekly update pull requests (`.github/dependabot.yml`); Dependabot alerts; a CycloneDX SBOM for each run. | Medium. The failing path of the gate has not run yet; Dependabot's behaviour with per-framework versions is not verified until the branch is merged. |
| B6-2 | A malicious or changed package is restored at build time. | T, E | Low | High | Medium | Reduce, partly: build tools are pinned in `.config/dotnet-tools.json`; a change of behaviour in a cryptographic dependency is caught by the known-answer tests and the `*_Compare_ShouldWork` tests. | Medium. There is no lock file, transitive pinning is off and no package source mapping exists ([00-inventory.md](00-inventory.md), section 2.5). Open. |

### 6.21 B7 Build and release pipeline

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| B7-1 | A third-party GitHub Action is changed and runs hostile code in the pipeline. | T, E | Low | High | Medium | Reduce: every action is pinned to a commit SHA (`.github/workflows/build.yml`, `cra-evidence.yml`, `publish-nuget.yml`); the workflows declare `permissions: contents: read` or `{}` and add rights per job. | Low. Runner images (`ubuntu-latest`, `windows-latest`) and the SDK patch version are not pinned. |
| B7-2 | A package that was not built from the reviewed source is published, or a stolen credential is used to publish. | S, T | Low | High | Medium | Reduce: `publish-nuget.yml` publishes only from the default branch and only on a manual run with `publish` set; the credential is a short-lived key from NuGet Trusted Publishing (no stored API key); the package gets a build provenance attestation (`actions/attest`) and checksums as release assets ([evidence/README.md](evidence/README.md)). | Medium. The `publish` and `release` jobs have not run in this form; the package has no author signature; builds are not checked for reproducibility. |

### 6.22 B8 Repository and maintainer accounts

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| B8-1 | A compromised maintainer account, or a mistake, changes `master` or starts a release without a second check. | S, T, E | Low | High | Medium | Reduce, partly: secret scanning with push protection is on; no credential is stored in the repository. | Medium. `master` has no branch protection and no rulesets; the default token permission of the repository is `write` ([00-inventory.md](00-inventory.md), section 2.3). Two-factor authentication of the accounts was not verified. Open (owner's settings). |
| B8-2 | The one maintainer is not available, and a vulnerability stays unfixed. | D | Medium | Medium | Medium | Accept: the owner decided on 2026-12-22 that there is no deputy ([07-vulnerability-handling.md](07-vulnerability-handling.md)). | Medium. |
| B8-3 | Details of an unfixed vulnerability become public early. | I | Medium | Medium | Medium | Reduce: private vulnerability reporting and the rule that the register holds no details before a fix (`SECURITY.md`, [registers/vulnerabilities.md](registers/vulnerabilities.md)). | Medium. The two existing findings were described on public branches before the rule existed (C-1). |

### 6.23 B9 Distribution of fixes to users

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| B9-1 | Users do not learn that a fixed version exists and stay on a vulnerable one. A library cannot update itself. | T, I | Medium | High | High | Reduce: GitHub security advisories, the deprecation of vulnerable versions on nuget.org, and supported lines with end dates ([07-vulnerability-handling.md](07-vulnerability-handling.md), `SECURITY.md`). | Medium. The process has not been used yet: no advisory is published, and C-1 is open. |

## 7. Summary of the residual risks

| Residual | Risks |
| --- | --- |
| High | C-1 |
| Medium | P1-4, P2-1, P2-2, P2-3, P2-4, P6-2, P8-3, P9-2, P11-1, P12-3, P14-1, P15-2, P16-1, B4-1, B6-1, B6-2, B7-2, B8-1, B8-2, B8-3, B9-1 |
| Low | All other rated rows |
| Not rated | C-2 |

Coverage of the tests, as supporting information: the report of run
51131762766 (artefact `code-coverage-report`, both target frameworks merged)
shows 90.5 % line coverage and 82 % branch coverage for the library (4 050 of
4 475 coverable lines; 1 706 of 2 078 branches), including generated regular
expression code. Coverage shows which code ran; it does not show that a threat
is treated.

## 8. Decisions and open items

| # | Item | Risk | State |
| --- | --- | --- | --- |
| 1 | Release 11.2.0; decide on a 10.x version with the fixes of HEIM-2026-002; score both findings and publish advisories | C-1, B9-1 | TODO(owner) |
| 2 | Review the 19 open code scanning alerts | C-2 | TODO(owner) |
| 3 | Default of PDF validation: integrity only. Keep and document, or change in a major version | P2-3, P2-4 | TODO(owner) |
| 4 | Time-stamping over `http` and without a check of the authority at signing time: accept or change | P4-3 | TODO(owner) |
| 5 | Associated data and a versioned wire format for AEAD and streaming | P8-3, P9-4 | Queued in `docs/hardening-plan.md` (12.0); needs the owner's go-ahead |
| 6 | Context binding of the hybrid key derivation | P15-2 | Queued in `docs/hardening-plan.md`; needs the owner's go-ahead |
| 7 | `MlKemEnvelopedCms` is not authenticated: verified, documented on the class and pinned by tests on 2026-12-22. An authenticated envelope (CMS AuthEnvelopedData) is not offered by the .NET class used | P16-1 | Documented; a different construction is product work and needs the owner's go-ahead |
| 8 | Hostile-input tests for keys and signatures (short AEAD inputs: done for ChaCha20 on 2026-12-22); known-answer vectors (ACVP, RFC 9106, RFC 9180); a test for `BouncyCastleRandom` | P11-1, P12-1, P12-3, P13-1, P13-2, B5-1 | Partly queued in `docs/hardening-plan.md` ("Test vectors"; the fuzz harness named there is for the PDF parser only); needs the owner's go-ahead |
| 9 | Evaluation of DocMDP and FieldMDP, long-term validation, streaming validation | P2-1, P2-2, P2-4 | Queued in `docs/hardening-plan.md` |
| 10 | Conditions of use for the user information: what the signer sees, `IsValid` without chain validation, discard of streaming output after a failure, storage of the HSS/LMS state, one key for one context, message limits, rehash of old password records | P1-4, P2-3, P6-2, P8-3, P8-4, P9-2, P14-1 | Task T8 (`05-user-information.md`) |
| 11 | Lock file or package source mapping for the build | B6-2 | Open |
| 12 | Branch protection, default token permission, two-factor authentication | B8-1 | TODO(owner): repository and account settings |
| 13 | Accept the residual risks B4-1 and B8-2 | B4-1, B8-2 | TODO(owner) |

## 9. Applicability of Annex I, Part I, point (2)

Basis: Art. 13(3) (the assessment indicates whether and how each requirement of
Part I, point (2) applies). This table says only whether a requirement applies
to this product and why. The status of each requirement, with evidence or a gap,
is the subject of T7 (`03-annex-I-mapping.md`). A requirement marked "not
applicable" needs its justification in the technical documentation (Art. 13(4)).

| Point | Short label | Applies | Reason, and the risks above that relate to it |
| --- | --- | --- | --- |
| (2)(a) | No known exploitable vulnerabilities at release | Yes | C-1, C-2, B6-1 |
| (2)(b) | Secure by default configuration; reset to the original state | Yes, in part | The defaults of the options apply (P2-3, P17, B2-1, [00-inventory.md](00-inventory.md), section 4.2). A reset does not apply: the library keeps no configuration or state. |
| (2)(c) | Vulnerabilities can be addressed by security updates | Yes, in part | Updates are new package versions (B9-1). Automatic installation and notification by the product do not apply: a library is updated by the integrator's build. |
| (2)(d) | Protection from unauthorised access | No | The library has no users, sessions, accounts or access control of its own ([00-inventory.md](00-inventory.md), section 4.3). It gives integrators the means for it (password hashing, signatures). |
| (2)(e) | Confidentiality of data | Yes | The purpose of the encryption functions; P8, P9, P10, P11, P15, P16, B4-1, B5-1 |
| (2)(f) | Integrity of data, commands, programs and configuration | Yes | P2, P3, P5, P8, P9, P13, P14, B7 |
| (2)(g) | Data minimisation | Yes, in part | The library processes only the data the caller passes in, stores none and sends none, except the digest sent to a time-stamping authority (P4-4). |
| (2)(h) | Availability of essential functions; resilience against denial of service | Yes | P1-1, P2-1, P4-1, P6-1, P7-2 |
| (2)(i) | No negative impact on the availability of other services | Yes, in part | The only outbound traffic is one request for each time-stamp and what chain building does when it is turned on (P4, B2-1). |
| (2)(j) | Limited attack surface | Yes | No listening interface; network features off by default; experimental interfaces are marked ([00-inventory.md](00-inventory.md), section 4.1; P11-1, P16-1) |
| (2)(k) | Reduced impact of an incident | Yes, in part | Zeroing of key buffers (B4-1), fixed limits (P1-1), no `unsafe` code (`Sources/Main/Main.csproj`). The library runs with the rights of the application and cannot isolate itself. |
| (2)(l) | Recording and monitoring of security events | No | The library has no log and no long-running activity; it reports results and errors to the caller, which decides what to record. The return values are in P2 (`PdfSignatureInfo.Errors`). |
| (2)(m) | Secure removal of data and settings | No | The library keeps no data and no settings. Temporary files are deleted after use (B3-1). |

TODO(owner): Confirm the three "No" rows. The Commission guidance does not name
a library as an example for them, so the reasoning here is not backed by a
published reading.

## 10. How Part I, point (1), Part II and Art. 13(5) are applied

| Requirement | Where it is applied |
| --- | --- |
| Annex I, Part I, point (1): security appropriate to the risks | This file (sections 6 to 8), `docs/hardening-plan.md`, the rules in `AGENTS.md` ("Conventions and invariants") |
| Annex I, Part II, points (1) to (8): vulnerability handling | [07-vulnerability-handling.md](07-vulnerability-handling.md), [08-reporting-procedure.md](08-reporting-procedure.md), [09-support-period.md](09-support-period.md), [registers/vulnerabilities.md](registers/vulnerabilities.md), [evidence/README.md](evidence/README.md), `SECURITY.md`. Status of each point: T7. |
| Art. 13(5): due diligence for third-party components | [00-inventory.md](00-inventory.md), section 3; risks B6-1 and B6-2; the scan and the SBOM in `.github/workflows/cra-evidence.yml`. Not done: a recorded check of each component's own security process and support period. |

## 11. When this file is updated

Art. 13(3) requires an update where appropriate during the support period.
Update this file:

- when a trust boundary is added or changed (a new parser, a new network
  feature, a new file the library writes);
- when a row of [registers/vulnerabilities.md](registers/vulnerabilities.md)
  is added, and again when its fix is released;
- when a queued item of section 8 is done or rejected;
- before each release of a new major or minor version;
- when a dependency of the released library is added or replaced.

## 12. Limits of this assessment

- One session prepared it from the source, the tests and the configuration. It
  is not a penetration test and not an independent review.
- No cryptographic review of the constructions was made (hybrid key
  derivation, streaming format, time-stamp binding).
- The behaviour of third-party decoders and of key validation inside the
  runtime and Bouncy Castle was not verified (P3-4, P12-3, P16-1).
- The last CI runs on the assessed commit are run 51131762766 (workflow
  "Tests", success on Linux and Windows; the macOS job is switched off) and
  run 51131762754 ("CRA evidence", success). After the fix of P8-2 and P16-1
  the suite passed locally on Windows: 612 tests (`net10.0`) and 625
  (`net11.0`); the two new tests of `MlKemEnvelopedCms` do not run on Windows.
- The ratings are qualitative and were not checked against incident data.
- The process controls of B8 and B9 have not been used in a real case.
