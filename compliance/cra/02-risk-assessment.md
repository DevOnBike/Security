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
  tests. They are not confirmed: the owner said on 2026-12-22 that the owner
  will read this file first. The owner has not confirmed or changed the
  ratings, and the risks of section 8 that are still open are not decided.

What was assessed: the source on branch `cra-file` at commit `94d273c`
(package version 11.2.0; not released at that time, released on 2026-12-22,
see the seventh update). Rows P8-2 and P16-1 were updated on
2026-12-22 after the fix that this assessment led to (section 11). The versions on nuget.org are older:
see risk C-1 in section 6.1.

Second update of 2026-12-22, for three things: the owner's second round of
decisions; the product change of commit `49fa812` (PDF validation default,
document size limit, limit on embedded certificates; version 11.2.0, not
released at that time); and the tests of commits `fc8e800` and `0153e95`
(`Tests/Pqc/HostileKeyAndSignatureTests.cs`). Updated: rows C-1, C-2, P1-4,
P2-1, P2-3, P2-4, P2-5, P4-3, P9-2, P10-1, P12-1, P12-3, P13-1, P13-2, P15-1,
P15-2, P17-2, B2-1, B4-1, B6-1, B8-1, B8-2 and B9-1, the new section 6.24,
and sections 7, 8, 9 and 12. No rating was changed in that update. Three
changes are proposed and marked as proposals: P2-3, P12-3 and P15-1.

Third update of 2026-12-22, for the owner's decision on the findings of
section 6.24 and for the product change of commits `886797c` and `d00ce82`
(hybrid encryption; version 11.2.0, not released at that time), with its tests and its
independent review. Updated: rows P12-3, P15-1 and P15-2, section 6.24, and
sections 7, 8 and 12. No rating was changed. The proposal for P15-1 is
withdrawn.

Fourth update of 2026-12-22, for the owner's instruction "do all of them" on
five closing items (fourth message, as the main session relayed it; not
verified) and commits `97dc89d`, `b6443eb`, `03e6006` and `7b4204e`: a test
that default PDF validation sends no request (row B2-1), the wipe of a copy
of key material (row B4-1), the fix of `cleanup.ps1` (row C-2), the
changelog, and the mutation numbers of section 6.24. Updated: those rows and
sections 8, 9 and 12. No rating was changed.

Fifth update of 2026-12-22, for the repository settings that were set that
day on the owner's instruction (branch protection on `master`, default
workflow token `read`). Updated: row B8-1 and section 8, row 12. No rating
was changed.

Sixth update of 2026-12-22: 15 code scanning alerts were dismissed (row C-2
and section 8, row 2), a severity is proposed for HEIM-2026-003 (section 8,
row 14), and on the owner's decision the open items are stated in plain
words without a marker. No rating was changed.

Seventh update of 2027-01-01, for two things. First, a correction: this file
said that version 11.2.0 is not released. Pull request #9 was merged into
`master` on 2026-12-22 as commit `7a10fc7`, and 11.2.0 was released from it
the same day (run 51174842972; release `v11.2.0`; nuget.org lists the
version; read on 2027-01-01, detail in
[evidence/README.md](evidence/README.md), section 3). Second, a review of
the released 11.2.0 on 2027-01-01 gave one finding graded high and seven
graded medium, register entries HEIM-2027-001 to HEIM-2027-003; their fixes
are in the working tree of branch `cra-file` for 11.3.0 and are not
committed, not merged and not released. Updated: rows C-1, C-2, P15-2,
P16-1, B5-1, B6-1, B7-2, B8-3 and B9-1, rows K-1 and K-4 of section 6.24,
the new section 6.25, and sections 7, 8 and 12. No rating was changed: a
rating is the owner's to confirm, and the rows that the new findings touch
are to be assessed again after the merge (section 6.25).

Eighth update of 2027-01-02, for the three register entries of that day
(HEIM-2027-004 to HEIM-2027-006), as section 11 asks. Added: section 6.26
and row 17 of section 8. No rating was changed and no row of section 6 was
rewritten: the fixes are in the working tree of branch `cra-file`, not
committed and not released, and the rows describe 11.2.0.

Ninth update of 2027-01-02, for register entry HEIM-2027-007: dated additions
to row P2-1, section 6.26 and row 17 of section 8. No rating was changed.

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
| Reasonably foreseeable misuse | Use of the validator's `IsValid` as proof of *who* signed after certificate chain validation was turned off, or with the broad trust store of the operating system as the only anchor; one key for more messages than the documented limit; loss of the updated key of a stateful signature scheme; format-preserving encryption of very small domains; a key shared between contexts without associated data. | Risks P2-3, P8-4, P14-1, P7-1, P8-3 below |
| Expected lifetime of use | Five years for a major version line, by the owner's decision; applied from the 11.x line on. The 10.x line is not supported (owner's decision of 2026-12-22). | [09-support-period.md](09-support-period.md) |

## 3. Assets

| # | Asset | Why it matters | Where it lives |
| --- | --- | --- | --- |
| A1 | Secret keys and private keys of the application | Their exposure breaks confidentiality and lets an attacker sign | Supplied by the caller (`ISecret`, DER in `AsymmetricPrivateKey.Content`, `X509Certificate2`); copied into temporary buffers (`Sources/Main/Primitives/SafeByteArray.cs`) |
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
| C-1 | The versions on nuget.org contain known weaknesses that are fixed only on this branch: HEIM-2026-001 (PDF signing and validation, version 11.1.0) and HEIM-2026-002 (password hashers and `EmailFpe`, 11.1.0 and earlier, including the 10.x line). They are described on public branches. | S, T, D | Medium | High | High | Reduce: the fixes and their tests are on this branch ([registers/vulnerabilities.md](registers/vulnerabilities.md), `docs/hardening-plan.md`). Owner's decisions of 2026-12-22: everything goes out in one package, 11.2.0; the 10.x line is not supported and gets no fix, and its users move to 11.2.0 or later, which also targets `net10.0`; both findings get a public advisory after the release. Not done: the release of 11.2.0 (no date; it needs the owner's separate go-ahead); the deprecation of the 10.x versions on nuget.org (owner's action at the release); the approval of the proposed severity; the advisories. | **High** until 11.2.0 is released. After that, the 10.x and 0.0.x versions stay on nuget.org with the weaknesses of HEIM-2026-002. The treatment for them is the deprecation notice and the advisory. Nobody checked how much the public API changed between 10.x and 11.x, so the cost of the move is not known. State on 2027-01-01, read that day: 11.2.0 is released (2026-12-22), so the fixes of HEIM-2026-001 and HEIM-2026-002 are in a version that users can install. Not done: no version is marked as deprecated on nuget.org, no advisory is published, and the proposed severity is not approved. The rating is not changed here, for two reasons: the owner has not confirmed the ratings, and the released 11.2.0 itself holds the eight findings of HEIM-2027-001 to HEIM-2027-003, which are described on a public branch and fixed only there (section 6.25). |
| C-2 | Open code scanning alerts on `master`: 19 at the first reading (3 CodeQL, 16 DevSkim), 4 since 2026-12-22 (3 CodeQL, 1 DevSkim). | Unknown | Not rated | Not rated | Not rated | Read on 2026-12-22 with the owner's permission; a proposal was made, and the 15 dismissals of it were made on 2026-12-22 by the main session with `gh api`, each with a reason, on the owner's instruction; read back for this file: 4 open, 15 dismissed ([00-inventory.md](00-inventory.md), section 6.3). 3 CodeQL alerts (`actions/missing-workflow-permissions` in `.github/workflows/build.yml`): fixed on this branch, expected to close after the merge, not verified on `master`. 12 DevSkim alerts (DS172412, "unsafe code", six files under `Sources/Main`): the flagged code no longer exists on `master` or on this branch; dismissed. (Since 2027-01-01 this branch has `unsafe` code in two other files, [00-inventory.md](00-inventory.md), section 2.5; whether DevSkim reports them is not checked.) 2 DevSkim alerts (DS173237, `Tests/Hashing/Sha3256Tests.cs`): the digest of a public test vector, a false positive; dismissed. 1 DevSkim alert (DS440100, `Tests/Pqc/HybridTests.cs`): a named curve in a test; dismissed. 1 DevSkim alert (DS113853, `cleanup.ps1`, line 1): a real finding in a developer script outside the package; the line is removed on this branch (commit `03e6006`). The alert stays open on `master` until the merge, and after it too until somebody closes it, because DevSkim no longer runs. | Not rated. No open alert points at a live weakness in `Sources/Main`. DevSkim last analysed an old commit and its workflow is removed, so its alerts never close by themselves and say nothing about code added later. Open: the 4 alerts that wait for the merge. Whether the 3 CodeQL alerts close then was not verified; the alert of `cleanup.ps1` has to be dismissed by hand as fixed. Nobody outside the project checked the 15 dismissals. State on 2027-01-01, read with `gh api`: no alert is open. GitHub closed the 3 CodeQL alerts as fixed on 2026-12-22 after the merge, and the alert of `cleanup.ps1` was dismissed that day with the reason "won't fix" ([00-inventory.md](00-inventory.md), section 6.3). |

### 6.2 P1 PDF document to sign

Code: `Sources/Main/PdfSigning/AbstractPdfSigner.cs`, `PdfStructure.cs`,
`PdfScanner.cs`, `PdfStreamDecoder.cs`, `PdfBytes.cs`, `PdfLimits.cs`.

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P1-1 | A crafted document exhausts memory or processor time: deep nesting, a stream that inflates to a huge size, a count or length that lies, an object that is parsed again for each reference. | D | High | Medium | High | Reduce: fixed limits in `PdfLimits.cs` (nesting 64; 64 MiB per decoded stream; 128 MiB decoded per document; 64 MiB raw stream; 4 000 000 cross-reference entries; 20 000 cached objects), applied in `PdfScanner.cs` (`MaxNesting`), `PdfStreamDecoder.cs` (`MaxDecodedStream`) and `PdfStructure.cs` (`MaxDecodedTotal`, `MaxRawStream`, `MaxXrefEntries`, `MaxCachedObjects`). Tests in `HostileInputTests`: `Sign_Should_RejectDeeplyNestedArrays`, `Decoder_Should_RejectAbsurdPredictorParameters`, `Structure_Should_RejectAnObjectStreamThatInflatesBeyondTheLimit`, `Structure_Should_ChargeAllStructuralStreamsAgainstOneBudget`, `Structure_Should_RejectMoreCrossReferenceEntriesThanTheLimit`, and the two damage tests (P1-2), which also have a time bound. | Low. The limits are constants for one document; an application that signs many documents at once needs its own quota. Offsets are `int`, so files above 2 GB are not supported. |
| P1-2 | A malformed document makes the signer throw an exception type the caller does not expect, and the application stops. | D | High | Low | Medium | Reduce: the documented types are `FormatException` and `NotSupportedException`. `EveryByteDamaged_Should_BeHandledCleanly` and `RandomDamage_Should_AlwaysBeHandledCleanly` (seed 20261220, 250 rounds) call `Sign` on damaged documents and fail on any other type (`AssertWellBehaved`). | Low. The damage tests call `MicrosoftPdfSigner` only; the parser is shared code in `AbstractPdfSigner`. |
| P1-3 | The signing step damages the document or an existing signature, or signs a document that must not be changed: a trailer whose `/Size` lies, a document certified with DocMDP level 1, an encrypted document. | T | Medium | High | High | Reduce: the signature is an incremental update; the original bytes are copied unchanged. `Sign_Should_NotOverwriteObjects_WhenTheTrailerSizeLies`; certified documents are refused (`AbstractPdfSigner.cs`, "DocMDP level 1"; `Sign_Should_RefuseDocumentsCertifiedAtLevelOne_HoweverTheyAreWritten`); encrypted documents are refused (`PdfStructure.cs`, check of `/Encrypt` in the trailer). | Low. |
| P1-4 | The signer signs content that the person did not see: the library signs the bytes it is given and does not render them. | S, R | Medium | High | High | Transfer: the application decides what is shown to the signer before it calls `Sign`. The library has no control for this. | Medium. The condition is stated in the user information ([05-user-information.md](05-user-information.md), item 5, point 1) and, since commit `49fa812`, in the documentation comment of `IPdfSigner` (`Sources/Main/PdfSigning/Abstractions/IPdfSigner.cs`) and in `README.md`, section "Conditions of secure use". |
| P1-5 | Text from the application's users (reason, location, contact, field name, appearance text) breaks out of a PDF string and adds objects to the signed file. | T | Medium | Medium | Medium | Reduce: `AbstractPdfSigner.PdfString` writes non-ASCII text as a hexadecimal string and escapes literal strings; `PdfSigningOptions.Validate` and `PdfSignatureAppearance.Validate` reject field names with a dot and absurd rectangles (`Options_Should_RejectDottedFieldNamesAndAbsurdRectangles`); `Tests/PdfSigning/PdfSignerTests.cs` (`Sign_Should_HandleTextThatNeedsEscaping`); `Tests/PdfSigning/VisibleSignatureTests.cs` (`Text_Should_BeFoldedIntoWinAnsi`). | Low. |

### 6.3 P2 PDF document to validate

Code: `Sources/Main/PdfSigning/AbstractPdfSignatureValidator.cs`,
`PdfValidationOptions.cs`, `PdfSignatureInfo.cs`, and the parser of P1.

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P2-1 | A crafted document exhausts memory or processor time during validation. | D | High | Medium | High | Reduce: the limits of P1-1, plus at most 100 signatures (`PdfLimits.MaxSignatures`, checked in `ValidateDocument`). Tests: `Validate_Should_RejectDeeplyNestedArrays`, `Validate_Should_RejectDeeplyNestedDictionaries`, `Validate_Should_NotChokeOnAnAbsurdStreamLength`, `Validate_Should_RejectAnObjectStreamThatDeclaresMoreObjectsThanItCanHold`, `Validate_Should_NotReparseTheSameObjectForEveryReference`, `Validate_Should_RefuseAnAbsurdNumberOfSignatures`, `Validate_Should_NotLetOneFieldTreeBeWalkedOverAndOverAgain`. Added for 11.2.0 on the owner's decision of 2026-12-22 (commit `49fa812`): `PdfValidationOptions.MaxDocumentLength`, default 256 MiB (`PdfLimits.DefaultMaxDocumentLength`), enforced by all three `Validate` overloads (`CheckLength` and `ReadBounded` in `AbstractPdfSignatureValidator.cs`). A larger document gives `FormatException`; a value below 1 gives `ArgumentOutOfRangeException`; a value above the largest array counts as that size. Tests in `HostileInputTests`: `Validate_Should_RejectADocumentLargerThanMaxDocumentLength_FromArrayStreamAndFile`, `Validate_Should_StopReadingAStream_ThatGivesMoreThanMaxDocumentLength`, `Validate_Should_Throw_ArgumentOutOfRangeException_ForAMaxDocumentLengthBelowOne`, `Validate_Should_RejectAStreamOfThreeGigabytes_WithoutReadingIt_WhateverTheLimitSays`, `Validate_Should_ReadASeekableStream_WhoseLengthCannotBeAsked`. Mutation of the checks: section 12. Added on 2027-01-02 for 11.3.0 (HEIM-2027-007; not released): the limits above are for one object or one stream, and now the work for a whole document has budgets. `PdfReadBudget` bounds what the parser reads, decodes and keeps, in signing too; `PdfSignatureBudget` bounds the bytes digested and the RSA keys of all signatures; `CmsBounds` bounds one CMS structure; `PdfStructure.ReadFields` refuses a form above `PdfLimits.MaxFormFields`. Tests in `Tests/PdfSigning/`: `PdfReadBudgetTests`, `SignatureWorkTests`, `CmsBoundsTests`, `FormFieldWalkTests`, and `SignedAttributesTests` for the verdict of the new signature check. | Medium. For 11.1.0 and 11.2.0 the treatment is incomplete (HEIM-2027-007). For 11.3.0 `CHANGELOG.md` states what stays: the worst file below 1 MB that is known costs the parser less than 2 seconds and less than 600 MB, and the RSA keys of one document cost Bouncy Castle about 8 seconds. Re-check after the merge. Validation still holds the whole document in memory. The default of 256 MiB is large for a server that takes uploads, so the integrator should lower it and limit how many documents are validated at once. Reading a stream that cannot tell its length needs about three times the size of the document for a moment (stated on `MaxDocumentLength`). Streaming validation is queued (`docs/hardening-plan.md`). |
| P2-2 | A forged "valid" verdict: content appended after the last signature, a signature that does not cover the file, data hidden after the CMS inside `/Contents`, or a throw-away signature that covers an appended revision. | S, T | High | High | High | Reduce: `ApplyDocumentPolicy` reports a signature as invalid when unsigned data follows the last signature, and lets only an *acceptable* signature vouch for the tail. Tests: `Validate_Should_NotAcceptARevisionAppendedAfterTheLastSignature`, `Validate_Should_NotLetAThrowawaySignatureVouchForAppendedContent`, `Validate_Should_RejectDataAfterTheCmsInsideContents`, `Validate_Should_LetCallersRequireThatTheSignatureCoversTheWholeFile`, `Validate_Should_AcceptAppendedRevisions_OnlyWhenTheCallerAsksFor`. | Medium. A revision that a later valid signature covers is accepted, and what it changed is not evaluated (DocMDP and FieldMDP are not evaluated). This is documented on `PdfValidationOptions.RequireWholeDocumentCoverage` and `PdfSignatureInfo.IsValid`; the evaluation is queued. |
| P2-3 | The application treats `IsValid` as proof of the signer's identity. Up to 11.1.0 the validator checks integrity and the signer binding only with the default options, so a signature made with any self-made certificate is reported as valid. | S | High | High | High | Reduce, with transfer. Owner's decision of 2026-12-22, a product change for 11.2.0 (commit `49fa812`): `PdfValidationOptions.ValidateCertificateChain` defaults to `true`. With default options a signature whose certificate does not chain to `TrustedCertificates`, or to the trust store of the operating system when that list is empty, has `IsValid == false`. Integrity-only validation is the explicit opt-out. Evidence: `Sources/Main/PdfSigning/PdfValidationOptions.cs`; `Validate_Should_RejectASelfSignedSigner_WithDefaultOptions` and `Validate_Should_AcceptASelfSignedSigner_OnlyWhenTrustedOrWhenChainValidationIsOff` in `Tests/PdfSigning/PdfSignatureValidatorTests.cs`; `ValidationOptions_Should_BeSafeByDefault` in `HostileInputTests`; `AGENTS.md` records the default as an invariant. The independent review of 2026-12-22 found no path where default options give `IsValid == true` for an untrusted signer (section 12). The purpose check and the weak-algorithm check are on by default (P3). | Medium, not changed: the ratings wait for the owner, and the released versions keep the old default (C-1). Proposed from the release of 11.2.0: Low. What remains then: integrity-only validation is still available to a caller who turns the check off; with an empty `TrustedCertificates` the trust store of the operating system decides, and it is broad; a valid chain does not say that the signer is the party the application expects; a self-signed signer certificate listed in `TrustedCertificates` without basicConstraints CA:FALSE is a trust anchor for whatever its key issues (stated on the option). These are conditions in the user information ([05-user-information.md](05-user-information.md), item 5, point 2). The review covered Windows and `net10.0` only. Relevant for Annex I, Part I, point (2)(b). |
| P2-4 | A signature made with a revoked certificate is accepted. | S | Medium | High | High | Transfer: `RevocationMode` is an option; the default is `NoCheck`, which avoids network access (B2). The change of P2-3 does not touch this default. Long-term validation data (PAdES-B-LT) is queued. | Medium. The safe result needs an action of the integrator. |
| P2-5 | A malformed document makes the validator throw an undocumented exception type, or the two validators disagree. | D, T | High | Low | Medium | Reduce: `Validate` converts arithmetic and lookup failures into `FormatException` (`AbstractPdfSignatureValidator.cs`, `Validate(byte[], …)`); both damage tests run both validators; `ParseDate_Should_RejectNonAsciiDigits_WithoutThrowing`; `Validate_Should_NotThrow_ForAMalformedCertificateExtension_AndAgreeAcrossValidators`. Found by the independent review of 2026-12-22 and fixed in the same commit `49fa812`: chain building now runs by default on certificates out of the document, and 500 self-signed authorities with one name made the chain engine of Windows throw `CryptographicException` out of `Validate`. Fix: `BuildChain` hands at most `PdfLimits.MaxChainCertificates` (50) embedded certificates to the engine and turns an exception of the engine into "chain not valid" with an error text. Tests in `HostileInputTests`: `Validate_Should_NotThrow_AndNotTrust_WhenTheSignatureEmbedsHundredsOfLookAlikeAuthorities`, `Validate_Should_ReportAnUntrustedChain_NotThrow_ForAVerificationTimeTheChainEngineRefuses`. | Low. The two tests pass on Linux and on both target frameworks in run 51146982144. The review and the mutation were made on Windows and `net10.0` only: chain building on Linux and macOS (exception types, cost with many certificates of one name) was not reviewed. With only the certificate limit removed the test still passes, because the `catch` covers it (section 12). |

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
| P4-3 | The connection to the authority uses plain `http`, and the client code contains no check that the authority's certificate is trusted. An on-path attacker can answer with a token of its own authority, which the signer then embeds. | S, T | Low | Medium | Low | Accept (owner's decision of 2026-12-22): the client keeps accepting `http` and does not check the authority at signing time. The integrator selects the URL and can use `https`. A validator with chain validation on, which is the default in 11.2.0, rejects such a token (P5-1). The condition is documented: [05-user-information.md](05-user-information.md), item 5, point 14, and, since commit `49fa812`, the documentation comment of `ITimestampClient` (`Sources/Main/PdfSigning/Abstractions/ITimestampClient.cs`) and `README.md`, section "Conditions of secure use". | Low. Accepted by the owner. |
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
`MicrosoftChaCha20Poly1305.cs`, `BouncyCastleChaCha20Poly1305.cs`,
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
| P9-2 | The application uses plaintext that `Decrypt` wrote before it found that the stream was cut. | T | Medium | Medium | Medium | Transfer: a cut is found only at the end, so the output of a failed call must be discarded. | Medium. The condition is in the user information ([05-user-information.md](05-user-information.md), item 5, point 9) and, since commit `49fa812`, on `IStreamingAead.Decrypt` (`Sources/Main/Cryptography/Abstractions/IStreamingAead.cs`). The library cannot enforce it. |
| P9-3 | The chunk counter overflows and a nonce repeats. | I, T | Low | High | Medium | Reduce: `checked { counter++; }` stops the operation after 2^32 chunks of 64 KiB. | Low. |
| P9-4 | The container has no version or format mark, so a later format cannot be told apart. | T | Low | Low | Low | Open: queued with the versioned wire format (12.0). | Low. |

### 6.11 P10 and P11 Wrapped keys and HPKE

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P10-1 | A modified wrapped key is unwrapped. | T | Medium | High | High | Reduce: AES-KW has an integrity check; `Tests/Cryptography/AesKeyWrapTests.cs` (`Unwrap_Should_Throw_ForTamperedData` for both wrappers, RFC 5649 known-answer test). Code: `Sources/Main/Cryptography/MicrosoftAesKeyWrap.cs`, `BouncyCastleAesKeyWrap.cs`. Since 2026-12-22 `Tests/Pqc/HostileKeyAndSignatureTests.cs` records what each wrapper throws for input of a wrong length, random input and a truncated or extended wrapped key. | Low. The wrappers add no checks of their own. The two wrappers throw different exception types for the same bad input (finding K-7, section 6.24). |
| P11-1 | A modified HPKE ciphertext, or one opened with other associated data, is accepted. | T | Medium | High | High | Reduce: `Sources/Main/Cryptography/MicrosoftHpke.cs` uses the HPKE of .NET 11; `Tests/Cryptography/HpkeTests.cs` (`Open_Should_Fail_ForWrongAssociatedData`, `Seal_Should_ProduceFreshEncapsulatedSecretPerMessage`). | Medium. The runtime API is experimental (`SYSLIB5009`); there is one implementation only, and no known-answer test from RFC 9180 was found in the test file. |

### 6.12 P12 Keys in DER form

Code: `Sources/Main/Cryptography/Contracts/AsymmetricPrivateKey.cs`,
`AsymmetricPublicKey.cs`, and the classes named in the inventory row.

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P12-1 | A malformed key stops the application with an exception of a decoder. | D | Medium | Low | Low | Reduce, partly: the decoders of the runtime and of Bouncy Castle reject malformed input. Since 2026-12-22 `Tests/Pqc/HostileKeyAndSignatureTests.cs` records the behaviour for empty, truncated, extended and random keys, keys of another algorithm or parameter set, and null (232 tests on `net10.0`, 243 on `net11.0`; commits `fc8e800` and `0153e95`; tests only, no product change, on the owner's approval). | Low. The tests pin what happens today; they do not unify it. Open findings of section 6.24: K-5 (`InvalidCastException` for a key of another algorithm), K-6 (`NullReferenceException` for null), K-8 (the key classes validate nothing), K-9 (a BER-encoded key is accepted). The exact exception types of the .NET classes were observed on Windows; Linux gives a subclass (section 12). |
| P12-2 | A public key is used where a private key is expected, or the reverse. | T | Low | Medium | Low | Reduce: both contract classes throw `InvalidOperationException` for the wrong kind. | Low. |
| P12-3 | A crafted public key (a point that is not on the curve, or a low-order point) makes a key agreement reveal information about the private key. | I | Low | High | Medium | Reduce: the product relies on the checks of Bouncy Castle (`PublicKeyFactory.CreateKey`, `ECDHBasicAgreement`) and of the runtime (`Sources/Main/PostQuantumCryptography/HybridKeyAgreement.cs`, `PqcEnvelopedCryptoService.cs`). Pinned by `Tests/Pqc/HostileKeyAndSignatureTests.cs`: every tested EC point that is not on the curve, the point at infinity and every tested low-order X25519 point is refused, and no secret is returned. Recipient side, where the key comes out of a ciphertext (`CryptographicException` since commits `886797c` and `d00ce82`, finding K-4): `HybridKeyAgreement_Should_ThrowCryptographicException_ForEphemeralPointNotOnCurve`, `HybridKeyAgreement_Should_ThrowCryptographicException_ForLowOrderX25519EphemeralPoint`, `Decrypt_Should_ThrowCryptographicException_ForEphemeralPointNotOnCurve`, `HybridDecryptor_Should_ThrowCryptographicException_ForLowOrderX25519EphemeralKey`. Sender side, where the caller supplies the key (types not changed): `HybridKeyAgreement_Should_ThrowArgumentException_ForRecipientPointNotOnCurve`, `HybridKeyAgreement_Should_ThrowInvalidOperationException_ForLowOrderX25519RecipientPoint`. Signatures: `Ed25519Signer_Should_ThrowArgumentException_ForSmallOrderPublicKey`. | Medium, not changed. Proposed: Low, because the checks of the components are pinned by tests. Limits: the tests cover the points they name; the refusal happens at the key agreement, not when the key object is made (K-8, section 6.24); an EC ephemeral key with explicit curve parameters chosen by the sender is refused only after 30 to 70 ms of work (review finding R-5, deferred; section 6.24). |

### 6.13 P13 and P14 Signatures to verify, HSS/LMS

Code: `Sources/Main/PostQuantumCryptography/MlDsaSigner.cs`,
`MicrosoftMlDsaSigner.cs`, `SlhDsaSigner.cs`, `MicrosoftSlhDsaSigner.cs`,
`Ed25519Signer.cs`, `HssSigner.cs`.

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P13-1 | A forged or modified signature, or a signature for other data or another key, is accepted. | S, T | Medium | High | High | Reduce: verification takes the data, the signature and the public key (`ISigner.VerifySignature`). Tests: `Tests/Pqc/MlDsaTests.cs` (`Verify_Should_Fail_ForTamperedData`, `…ForWrongKey`, `…ForTamperedSignature`), `SlhDsaTests.cs` (`Verify_Should_Fail_ForTamperedData`), `Ed25519Tests.cs` (`Verify_Should_Fail_ForTamperedDataSignatureOrKey`, RFC 8032 vectors). Since 2026-12-22 `Tests/Pqc/HostileKeyAndSignatureTests.cs`: an empty, truncated, extended or random signature gives `false` in all five signers (`Signer_Should_ReturnFalse_ForEmptySignature`, `…ForTruncatedSignature`, `…ForSignatureWithOneExtraByte`, `…ForRandomSignatureOfRightLength`), and a non-canonical Ed25519 scalar is refused. | Low. Known-answer vectors for ML-DSA, SLH-DSA and ML-KEM (NIST ACVP) are not pinned; queued. Open findings of section 6.24: K-2 (the .NET ML-DSA class verifies a signature of another parameter set), K-3 (null data verifies as the empty message in the Bouncy Castle ML-DSA and SLH-DSA signers), K-9 (several encodings of one key). |
| P13-2 | A malformed signature or key throws instead of returning `false`. | D | Medium | Low | Low | Reduce, partly: all five signers return `false` for a malformed signature, and `HssSigner.VerifySignature` returns `false` for a malformed key too. Recorded since 2026-12-22 by `Tests/Pqc/HostileKeyAndSignatureTests.cs` (tests only, no product change). | Low. For a malformed key the other signers pass an exception to the caller, and the type depends on the implementation (K-5, K-6, section 6.24). The .NET SLH-DSA class was tested only on a platform without SLH-DSA support (Windows). |
| P14-1 | A one-time key of HSS/LMS is used twice, because the updated private key was not stored before the signature left (crash, restored backup, two processes). Forgery becomes possible. | S, T | Medium | High | High | Transfer, with reduction: `IStatefulSigner.CreateSignature` returns the updated key (`StatefulSignatureResult.UpdatedPrivateKey`), and the scheme is not offered through the stateless `ISigner` (`AGENTS.md`, HSS/LMS rule). `Tests/Pqc/HssTests.cs` (`CreateSignature_Should_Throw_WhenStateIsExhausted`). | Medium. The library cannot enforce the storage step; it must be a condition in the user information (T8). |

### 6.14 P15 and P16 Hybrid envelopes and CMS EnvelopedData

Code: `Sources/Main/PostQuantumCryptography/PqcEnvelopedCryptoService.cs`,
`HybridEncryptor.cs`, `HybridDecryptor.cs`, `HybridKeyAgreement.cs`,
`MlKemEnvelopedCms.cs`.

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P15-1 | A modified field of an envelope (ciphertext, encapsulation, nonce, tag, wrapped key) is accepted. | T | High | High | High | Reduce: the data key and the data are each protected with AES-GCM; a changed ML-KEM encapsulation gives another key and the tag check fails. Tests: `Tests/Pqc/PqcEnvelopeHybridTests.cs` (`Decrypt_Should_Fail_WhenClassicalEncapsulationTampered`), `HybridEncryptionTests.cs` (`Decrypt_Should_Fail_ForTamperedCiphertext`, `Decrypt_Should_Fail_ForWrongClassicalKey`), and `Tests/Pqc/HostileKeyAndSignatureTests.cs`, one case for each field and each kind of damage (`PqcEnvelopedCryptoService_Should_ThrowPinnedException_ForDamagedField`). Finding K-1 (a re-encoded or negated ephemeral public key still decrypted) is fixed for 11.2.0 in commits `886797c` and `d00ce82`: the key of `HybridEncryptor`/`HybridDecryptor` and of `PqcEnvelopedCryptoService` is bound to both encapsulations (`HybridKeyAgreement.BindingInfo`). Tests in `Tests/Pqc/HybridKeyBindingTests.cs`: `HybridDecryptor_Should_Reject_AReencodedEcEphemeralKey`, `HybridDecryptor_Should_Reject_AReencodedX25519EphemeralKey`, `HybridDecryptor_Should_Reject_AnEncapsulationOfAnotherCiphertext`, `PqcEnvelopedCryptoService_Should_Reject_AReencodedEphemeralKey`, `PqcEnvelopedCryptoService_Should_Reject_AnEncapsulationOfAnotherEnvelope`. Independent review: done on 2026-12-22 (section 6.24). | Low, not changed. The proposal "Medium" of the second update is withdrawn with the fix. What remains: ciphertexts written by versions before 11.2.0 are still read by default, through one more attempt with the earlier derivation, and such a ciphertext keeps the earlier property (several valid ciphertexts for one message) until the caller passes `acceptLegacyKeyDerivation: false`; the tests pin this too (`HybridDecryptor_Should_Decrypt_ALegacyCiphertextWithReencodedEphemeralKey_UnlessLegacyDerivationIsRefused`). In the default mode a forged or earlier envelope makes `PqcEnvelopedCryptoService` run the key agreement and the decapsulation twice (R-4, deferred). The exception types for a bad ciphertext are not unified (K-7, deferred). Not run on Linux or macOS by the reviewer. |
| P15-2 | A weakness in one of the two key exchanges, or in how they are combined, exposes the key. | I | Low | High | Medium | Reduce: both shared secrets are concatenated and passed through a key derivation function (`CombineAndDerive` in `PqcEnvelopedCryptoService.cs`, `HybridEncryptor.DeriveKey`); the classical half uses a fresh ephemeral key for each message (`AGENTS.md` rule). Since commit `886797c` (11.2.0, released on 2026-12-22) the derivation is bound to both encapsulations: its info, or context, is a label followed by SHA-256 of the two encapsulations, each with its length (`HybridKeyAgreement.BindingInfo` in `Sources/Main/PostQuantumCryptography/HybridKeyAgreement.cs`; `AGENTS.md` records the layout as an invariant). Tests: the layout by hand (`BindingInfo_Should_MatchTheDocumentedLayout_ForAKnownAnswer` and the other `BindingInfo_Should_…` tests of `Tests/Pqc/HybridKeyBindingTests.cs`); the binding with each key derivation function of the library (`Envelope_Should_RoundTrip_AndRejectAReencodedEphemeralKey_ForEveryKdf` in `Tests/Pqc/PqcEnvelopeExtensionTests.cs`); earlier ciphertexts from `Tests/Pqc/HybridLegacyVectors.cs`. Independent review: done on 2026-12-22 (section 6.24). | Medium. Not bound: the public keys of the recipient. ML-KEM binds its own key inside the KEM; the classical half does not. Binding them is a further change of the format, deferred by the owner to 12.0 with a versioned format (`docs/hardening-plan.md`). The binding goes through the context of `IKeyDerivationFunction`: a key derivation function of the caller that ignores its context removes it (a condition of use, [05-user-information.md](05-user-information.md), item 5, point 18). A subclass of `PqcEnvelopedCryptoService` written before 11.2.0 has to follow the contract in the class comment (R-1, R-2, section 6.24). "X-Wing and context strings" stays queued. The earlier derivation stays in the code to read earlier ciphertexts (P15-1). The review was of the code and its behaviour; no cryptographic review of the construction by a cryptographer was made. |
| P15-3 | Temporary keys stay in memory after use. | I | Low | High | Medium | Reduce: `CryptographicOperations.ZeroMemory` in `finally` blocks of `PqcEnvelopedCryptoService`; `SafeByteArray` in `HybridDecryptor`. | See B4-1. |
| P16-1 | A modified CMS `EnvelopedData` is decrypted to altered data, or a malformed one exploits a defect of the decoder. | T, D | Medium | Medium | Medium | Transfer, with reduction: checked on 2026-12-22, the content is encrypted with AES-256-CBC, which is not authenticated. The class now sets that algorithm explicitly and states the limit in its summary (`MlKemEnvelopedCms.cs`). `Tests/Pqc/MlKemEnvelopedCmsTests.cs`: `Encrypt_Should_UseAes256Cbc_OnSupportedPlatforms` and `Decrypt_Should_NotDetectAModifiedEnvelope_OnSupportedPlatforms`, which documents that a changed envelope decrypts without an error. Decoding is done by `System.Security.Cryptography.Pkcs`. | Medium. The envelope gives confidentiality only; the integrator must sign the content when integrity matters (T8, user information). The API is experimental (`SYSLIB5006`). The tests of this class run only on a platform with ML-KEM support in the runtime, which today is the Linux runner of CI. To be checked again: on 2027-01-01 the main session stated that the CI runners cannot run the ML-KEM path of this class, because their OpenSSL is older than 3.5. That contradicts the sentence before; neither statement was verified for this file. Finding H1 of 2027-01-01 (HEIM-2027-001) is in `Decrypt` of this class; see section 6.25. |

### 6.15 P17 Options objects

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P17-1 | The integrator sets values that make hashes unverifiable or very costly, or changes the options object after the hasher was created. | D, T | Medium | Medium | Medium | Reduce: `PasswordHasherOptions.Validate` and `Argon2PasswordHasherOptions.Validate` check ranges and consistency; both hashers call `Validate` in the constructor and again before each hash. `HostileRecordTests.cs`. | Low. A deliberately weak but consistent setting (for example very few iterations) is accepted. |
| P17-2 | The integrator weakens validation without noticing. | S | Low | High | Medium | Reduce: every weaker behaviour of `PdfValidationOptions` needs an explicit opt-in with a documented reason; `ValidationOptions_Should_BeSafeByDefault` pins the defaults, since commit `49fa812` also `ValidateCertificateChain` and `MaxDocumentLength`. | Low. Up to 11.1.0 the default is integrity only; in 11.2.0 integrity-only validation is an explicit opt-out (P2-3). |
| P17-3 | Invalid signing options produce a broken document. | T | Medium | Low | Low | Reduce: `PdfSigningOptions.Validate`, `PdfSignatureAppearance.Validate`, called in `AbstractPdfSigner` before any output. Added on 2027-01-02 for branch `cra-file` (11.3.0, not released): a `PrivateKey` that is not the key of the certificate is refused after output has started, so a stream of the caller then holds an incomplete document; the overload with paths writes a temporary file and removes it. | Low. |

### 6.16 B2 Certificate chain building by the operating system

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| B2-1 | A document makes the validating server contact addresses of the attacker's choice (issuer certificates, revocation data), which exposes the server's network position or delays validation. | I, D | High | Medium | High | Reduce: `BuildChain` sets `DisableCertificateDownloads` unless `AllowCertificateDownloads` is set; `RevocationMode` defaults to `NoCheck`; `UrlRetrievalTimeout` defaults to 10 seconds. `ValidationOptions_Should_BeSafeByDefault` pins these defaults. Changed for 11.2.0 (commit `49fa812`, P2-3): chain building is on by default. With default options the chain engine of the operating system therefore runs on certificates from the document, and the settings above are what keeps it off the network. Observed since commit `97dc89d` by `Tests/PdfSigning/NoNetworkAccessTests.cs`: the signer certificate names a loopback listener for its issuer (AIA), its revocation list (CDP) and OCSP, and `Validate_Should_SendNoRequest_WithDefaultOptions_ForACertificateThatNamesDownloadAddresses` (issuer absent; both validators; array and stream; with and without trust anchors) and `Validate_Should_SendNoRevocationRequest_WithDefaultOptions_ForATrustedChain` require zero connections. Two controls show that the listener can be reached: `Validate_Should_ContactTheAddressInTheCertificate_OnlyWhenDownloadsAreAllowed` and `Validate_Should_ContactTheRevocationAddress_OnlyWhenRevocationCheckingIsOn`. Mutation by the main session (`net10.0`, Windows): with `DisableCertificateDownloads = false` one test fails; with revocation mode `Online` by default one test fails. | Low with the defaults. The four tests pass on Linux and on Windows on both target frameworks (run 51164738911 of the workflow "Tests" on commit `7b4204e`, read for this file). Not covered by the tests: the chain of a time-stamp token, which goes through the same `BuildChain` with the same options, and macOS, where nothing is tested. When the integrator turns on online revocation or downloads, the addresses come from certificates inside the document; that is the integrator's decision. |

### 6.17 B3 Files the library writes

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| B3-1 | Another local user reads or replaces the spool file or the temporary output file of a signing operation. | I, T | Low | Medium | Low | Reduce: `CreateTemporaryFile` in `AbstractPdfSigner.cs` creates the files for the owner only on Unix (`UnixCreateMode`), the spool file has a random name and `DeleteOnClose`, and the output is written next to the target and then moved over it; the mode of the original is kept (`SignInPlace_Should_KeepThePermissionsOfTheOriginalFile`). | Low. On Windows the files take the access rights of their directory. |

### 6.18 B4 Key material in memory

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| B4-1 | Key material stays in memory after use and is exposed by a memory dump, a swap file or another defect of the application. | I | Low | High | Medium | Reduce: keys are filled into buffers on the pinned object heap that are zeroed on dispose (`Sources/Main/Primitives/SafeByteArray.cs`, `SafeByteSpan.cs`); the library stores no key; `Tests/SafeMemoryTests.cs`. Since commit `b6443eb` `BouncyCastleHkdfKeyDerivationFunction` zeroes its own copy of the input key material; the copies that Bouncy Castle makes inside its objects stay until they are collected. | Medium. Copies outside the library's control stay: the caller's `ISecret`, key objects inside Bouncy Castle and the runtime, private keys held as DER in `AsymmetricPrivateKey.Content`, and passwords passed as `string`. Accepted by the owner on 2026-12-22 as a limit of a managed runtime. Recorded after that acceptance and not part of it: the key classes keep the caller's array, and `Dispose` wipes the caller's buffer (K-8, section 6.24). |

### 6.19 B5 Random numbers

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| B5-1 | Weak or repeated random values give predictable keys or a repeated nonce. | I, T | Low | High | Medium | Reduce: `DefaultRandom` uses `System.Security.Cryptography.RandomNumberGenerator`; `BouncyCastleRandom` uses an SP 800-90A generator (`Sources/Main/Randomization/RecommendedSecureRandom.cs`). | Low. `IRandom` can be replaced by the integrator. `BouncyCastleRandom` has no test: the coverage report of run 51131762766 shows 0 % for it and 41.4 % for the `Randomization` folder. To be assessed again after the merge: finding M7 of 2027-01-01 (HEIM-2027-003) is in `RecommendedSecureRandom.cs`, so "Low" is not supported for the released 11.2.0 (section 6.25). |

### 6.20 B6 Third-party components

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| B6-1 | A dependency of the released library (Bouncy Castle, the Microsoft packages) has a known vulnerability, and a release ships with it. | T, I, D | Medium | High | High | Reduce: versions only in `Directory.Packages.props`; the evidence workflow scans the solution and stops a release when the released library has a vulnerable dependency (`.github/workflows/cra-evidence.yml`, step "Scan dependencies for known vulnerabilities"); since commit `9bd64e9` the same step tests the decision of the gate with five made-up reports on every run (run 51143654610: all five as expected; [evidence/README.md](evidence/README.md), section 6); weekly update pull requests (`.github/dependabot.yml`); Dependabot alerts; a CycloneDX SBOM for each run. | Medium. No real release has been stopped by the gate, and the scan has not reported a real finding. Corrected on 2027-01-01: one release was made with this pipeline (11.2.0, run 51174842972), and its scan report names no vulnerable package. Dependabot has opened four pull requests since the merge (#10 to #13: a build tool and an action); none concerns the Microsoft packages, so its behaviour with per-framework versions is still not verified. `docs/hardening-plan.md` records CVE entries of 2026-10-02 for Bouncy Castle versions before 2.7.0, the pinned version, and states that they were not found in the GitHub advisory database; not verified for this file. |
| B6-2 | A malicious or changed package is restored at build time. | T, E | Low | High | Medium | Reduce, partly: build tools are pinned in `.config/dotnet-tools.json`; a change of behaviour in a cryptographic dependency is caught by the known-answer tests and the `*_Compare_ShouldWork` tests. | Medium. There is no lock file, transitive pinning is off and no package source mapping exists ([00-inventory.md](00-inventory.md), section 2.5). Open. |

### 6.21 B7 Build and release pipeline

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| B7-1 | A third-party GitHub Action is changed and runs hostile code in the pipeline. | T, E | Low | High | Medium | Reduce: every action is pinned to a commit SHA (`.github/workflows/build.yml`, `cra-evidence.yml`, `publish-nuget.yml`); the workflows declare `permissions: contents: read` or `{}` and add rights per job. | Low. Runner images (`ubuntu-latest`, `windows-latest`) and the SDK patch version are not pinned. |
| B7-2 | A package that was not built from the reviewed source is published, or a stolen credential is used to publish. | S, T | Low | High | Medium | Reduce: `publish-nuget.yml` publishes only from the default branch and only on a manual run with `publish` set; the credential is a short-lived key from NuGet Trusted Publishing (no stored API key); the package gets a build provenance attestation (`actions/attest`) and checksums as release assets ([evidence/README.md](evidence/README.md)). | Medium. Corrected on 2027-01-01: the `publish` and `release` jobs ran once, in run 51174842972 for 11.2.0, and the provenance of that package verifies ([evidence/README.md](evidence/README.md), section 3). The package has no author signature; builds are not checked for reproducibility. |

### 6.22 B8 Repository and maintainer accounts

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| B8-1 | A compromised maintainer account, or a mistake, changes `master` or starts a release without a second check. | S, T, E | Low | High | Medium | Reduce, partly: secret scanning with push protection is on; no credential is stored in the repository. Two-factor authentication is on for the GitHub account and for the nuget.org account (owner's statement of 2026-12-22, not verified). Since 2026-12-22 (owner's instruction; set by the main session, read for this file with `gh api` after the change): `master` is protected (a pull request is required, with 0 approving reviews; the status checks `linux` and `windows` are required (the jobs of `.github/workflows/build.yml`; `strict` is false); the rule applies to administrators (`enforce_admins` true); force pushes and deletion of the branch are off), and the default token permission of the repository is `read`, without the right to approve pull requests ([00-inventory.md](00-inventory.md), section 2.3). | Medium; the rating is not changed. The protection stops a direct push, a force push and a merge with a failing `linux` or `windows` job, so it reduces mistakes. It does not add a second check: 0 approving reviews are required, because there is one maintainer. A compromised maintainer account is an administrator and can change or remove the protection. Tags and releases are not covered; the `evidence` job and the CodeQL checks are not required for a merge. No ruleset exists. |
| B8-2 | The one maintainer is not available, and a vulnerability stays unfixed. | D | Medium | Medium | Medium | Accept: the owner decided on 2026-12-22 that there is no deputy ([07-vulnerability-handling.md](07-vulnerability-handling.md)), and accepted the residual risk in the second round of answers of that day. | Medium. Accepted by the owner. |
| B8-3 | Details of an unfixed vulnerability become public early. | I | Medium | Medium | Medium | Reduce: private vulnerability reporting and the rule that the register holds no details before a fix (`SECURITY.md`, [registers/vulnerabilities.md](registers/vulnerabilities.md)). | Medium. The findings of HEIM-2026-001 and HEIM-2026-002 were described on public branches before the rule existed (C-1). The nine behaviours of section 6.24 are described in a public test file and in this file without a triage; if one of them is a vulnerability, the rule was not kept for it either. Nor was it kept for the findings of 2027-01-01: they are described in `CHANGELOG.md`, `docs/hardening-plan.md` and the tests on a public branch before 11.3.0 is released, and the fix was not made in a private fork ([registers/vulnerabilities.md](registers/vulnerabilities.md)). |

### 6.23 B9 Distribution of fixes to users

| ID | Threat | STRIDE | L | I | Risk | Treatment and evidence | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| B9-1 | Users do not learn that a fixed version exists and stay on a vulnerable one. A library cannot update itself. | T, I | Medium | High | High | Reduce: GitHub security advisories, the deprecation of vulnerable versions on nuget.org, and one supported line with an end date (11.x, December 2031; [07-vulnerability-handling.md](07-vulnerability-handling.md), `SECURITY.md`). Owner's decisions of 2026-12-22: both register entries get a public advisory after 11.2.0 is on nuget.org, and the 10.x versions are marked as deprecated at that release. | Medium. The process has not been used yet: no advisory is published, no version is deprecated, and C-1 is open. Read on 2027-01-01, ten days after 11.2.0 reached nuget.org: still no advisory and no deprecated version. Users of 10.x get a fix only by moving to another major line; how much the public API changed was not checked. |

### 6.24 Findings of the tests for keys, signatures and encapsulations

`Tests/Pqc/HostileKeyAndSignatureTests.cs` (commits `fc8e800` and `0153e95`)
recorded the behaviour, at that time, of the code that takes keys,
signatures and encapsulations from outside. The owner first approved tests
only, with no product change. The tests showed nine behaviours that needed a
decision of the owner.

Owner's decision of 2026-12-22 (third message, as the main session relayed
it; not verified): fix everything from medium upward now, in this pull
request; the minor findings can wait and are written down as work to do. The
main session named K-1 and K-4 as the findings from medium upward and the
other seven as minor. This file has no rating for the single findings, and
the basis of that grading is not recorded here. Whether one of the nine can
be exploited in an application is not established.

State at commit `d00ce82`: K-1 and K-4 are fixed and tested, and the fix was
reviewed; the other seven are deferred. For a deferred finding, the test
named below pins the behaviour as it is, so a fix has to change that test.
For K-1 and K-4 the tests now pin the corrected behaviour (commit `d00ce82`
changed 53 cases of the test file).

| ID | Finding | Where | Test that records it | Related rows | State |
| --- | --- | --- | --- | --- | --- |
| K-1 | A re-encoded or negated ephemeral public key, and an X25519 key with the top bit flipped, still decrypted. The bytes of the encapsulation were not bound into the key derivation, so one message had several valid ciphertexts. The tests showed no exposure of the key or the plaintext | `Sources/Main/PostQuantumCryptography/HybridDecryptor.cs`, `HybridEncryptor.cs`, `PqcEnvelopedCryptoService.cs`, `HybridKeyAgreement.cs` | Now pinned as rejected: `HybridDecryptor_Should_Reject_AReencodedEphemeralKey`, `PqcEnvelopedCryptoService_Should_Reject_AReencodedEphemeralKey`, `HybridDecryptor_Should_Reject_AnX25519EphemeralKeyWithTopBitFlipped`; `Tests/Pqc/HybridKeyBindingTests.cs` | P15-1, P15-2 | Fixed in 11.2.0 (released on 2026-12-22) in commits `886797c` and `d00ce82`. Tested; independent review done on 2026-12-22. See "The fix of K-1 and K-4" below |
| K-2 | The .NET classes accept another parameter set: `MicrosoftMlDsaSigner` verifies an ML-DSA-44 signature, and `MicrosoftMlKemEncapsulation` encapsulates to an ML-KEM-512 or ML-KEM-1024 key. The Bouncy Castle classes refuse. The two implementations of one interface differ | `Sources/Main/PostQuantumCryptography/MicrosoftMlDsaSigner.cs`, `MicrosoftMlKemEncapsulation.cs` | `MicrosoftMlDsaSigner_Should_ReturnTrue_ForKeyOfAnotherParameterSet`, `MicrosoftMlKemEncapsulation_Should_Encapsulate_ForKeyOfAnotherParameterSet`; for Bouncy Castle `MlDsaSigner_Should_ThrowArgumentException_ForKeyOfAnotherParameterSet` | P12-1, P13-1 | Deferred by the owner on 2026-12-22. Not started; see `docs/hardening-plan.md` |
| K-3 | Null data verifies as the empty message in the Bouncy Castle ML-DSA and SLH-DSA signers | `Sources/Main/PostQuantumCryptography/MlDsaSigner.cs`, `SlhDsaSigner.cs` | `MlDsaSigner_Should_ReturnTrue_ForNullDataWhenSignatureCoversEmptyMessage`, `SlhDsaSigner_Should_ReturnTrue_ForNullDataWhenSignatureCoversEmptyMessage` | P13-1 | Deferred by the owner on 2026-12-22. Not started; see `docs/hardening-plan.md` |
| K-4 | `InvalidCastException` and `IndexOutOfRangeException` could be reached from a field of a ciphertext (the ephemeral key) | `Sources/Main/PostQuantumCryptography/PqcEnvelopedCryptoService.cs`, `HybridKeyAgreement.cs` | Now pinned as `CryptographicException`: `Decrypt_Should_ThrowCryptographicException_ForEphemeralKeyOfAnotherType`, `Decrypt_Should_ThrowCryptographicException_ForEmptyEphemeralPoint`, `HybridKeyAgreement_Should_ThrowCryptographicException_ForEmptyEphemeralPoint`, `HybridKeyAgreement_Should_ThrowCryptographicException_ForEphemeralKeyOfUnknownAlgorithm`, `HybridKeyAgreement_Should_ThrowCryptographicException_ForEphemeralEcKeyWithImplicitCurve` | P12-3, P15-1 | Fixed in 11.2.0 (released on 2026-12-22) in commits `886797c` and `d00ce82`, for the recipient side. Tested; independent review done on 2026-12-22. See "The fix of K-1 and K-4" below |
| K-5 | A well-formed key of another algorithm gives `InvalidCastException` in the Bouncy Castle signers and key encapsulation | `Sources/Main/PostQuantumCryptography/MlDsaSigner.cs`, `SlhDsaSigner.cs`, `Ed25519Signer.cs`, `MlKemEncapsulation.cs` | `BouncyCastleSigner_Should_ThrowInvalidCastException_ForPublicKeyOfAnotherAlgorithm`, `MlKemEncapsulation_Should_ThrowInvalidCastException_ForPublicKeyOfAnotherAlgorithm`, `MlKemEncapsulation_Should_ThrowInvalidCastException_ForPrivateKeyOfAnotherAlgorithm` | P12-1, P13-2 | Deferred by the owner on 2026-12-22. Not started; see `docs/hardening-plan.md` |
| K-6 | Null arguments give `NullReferenceException` in many places, not an argument exception | The classes of K-1 to K-5 | `BouncyCastleSigner_Should_ThrowNullReferenceException_ForNullSignature`, `BouncyCastleSigner_Should_ThrowNullReferenceException_ForNullPublicKey`, `Kem_Should_ThrowNullReferenceException_ForNullKeyObject`, `HybridDecryptor_Should_ThrowNullReferenceException_ForNullArgument`, `PqcEnvelopedCryptoService_Should_ThrowNullReferenceException_ForNullEnvelope` | P12-1, P13-2 | Deferred by the owner on 2026-12-22. Not started; see `docs/hardening-plan.md` |
| K-7 | No single exception type for a bad ciphertext. Several types still leave the two `Decrypt` methods: for example a post-quantum encapsulation or a nonce of a wrong length gives `ArgumentException`, and a null field gives different types. Seven types were reported at commit `0153e95`; the types were not counted again after the fix of K-4. `BouncyCastleAesKeyWrap.Unwrap` throws `InvalidCipherTextException` where `MicrosoftAesKeyWrap` throws `ArgumentException` or `CryptographicException` | `Sources/Main/PostQuantumCryptography/HybridDecryptor.cs`, `PqcEnvelopedCryptoService.cs`; `Sources/Main/Cryptography/BouncyCastleAesKeyWrap.cs`, `MicrosoftAesKeyWrap.cs` | `PqcEnvelopedCryptoService_Should_ThrowPinnedException_ForDamagedField`, `HybridDecryptor_Should_ThrowDifferentExceptions_ForNullFieldOtherThanClassicalEncapsulation`, `HybridDecryptor_Should_ThrowArgumentException_ForEmptyOrWrongLengthPqcEncapsulation`, `BouncyCastleAesKeyWrap_Should_ThrowInvalidCipherTextException_ForRandomInputOfValidLength`, `MicrosoftAesKeyWrap_Should_ThrowDifferentExceptions_ForTruncatedOrExtendedWrappedKey` | P10-1, P15-1 | Deferred by the owner on 2026-12-22. Not started; see `docs/hardening-plan.md` |
| K-8 | The key classes validate nothing, keep the caller's array, and `Dispose` of a private key wipes the caller's buffer | `Sources/Main/Cryptography/Contracts/AsymmetricPublicKey.cs`, `AsymmetricPrivateKey.cs` | `AsymmetricPublicKey_Should_AcceptAnyContent_ForEmptyTruncatedOrRandomInput`, `AsymmetricPrivateKey_Should_AcceptAnyContent_ForEmptyTruncatedOrRandomInput`, `AsymmetricKey_Should_KeepCallerArray_ForContent`, `AsymmetricPublicKey_Should_AcceptLowOrderPoint_ForX25519KeyParameters` | P12-1, P12-2, P12-3, B4-1 | Deferred by the owner on 2026-12-22. Not started; see `docs/hardening-plan.md` |
| K-9 | The Bouncy Castle ML-DSA signer accepts a BER-encoded key, so one key has several encodings. The .NET class refuses it | `Sources/Main/PostQuantumCryptography/MlDsaSigner.cs` | `MlDsaSigner_Should_ReturnTrue_ForBerEncodedPublicKey`; for .NET `MicrosoftMlDsaSigner_Should_ThrowCryptographicException_ForBerEncodedPublicKey` | P12-1, P13-1 | Deferred by the owner on 2026-12-22. Not started; see `docs/hardening-plan.md` |

What the same tests show without a finding: a malformed, truncated, extended
or random signature gives `false` in all five signers; every tested EC point
off the curve, the point at infinity and every tested low-order X25519 point
is refused and no secret is returned; a wrong ML-KEM ciphertext of the right
length gives a pseudo-random secret, which is the design of ML-KEM
(`Kem_Should_ReturnPseudoRandomSecret_ForWrongCiphertextOfRightLength`).

#### The fix of K-1 and K-4

Commits `886797c` (the fix) and `d00ce82` (tests, fixes after the review,
the contract for subclasses); version 11.2.0, released on 2026-12-22. Commit `b0ad808`
between them changes documentation comments only.

What changed:

- K-1. The key of `HybridEncryptor`/`HybridDecryptor` and the key that wraps
  the data key in `PqcEnvelopedCryptoService` are bound to both
  encapsulations. The info of the key derivation, or its context, is a label
  followed by SHA-256 of the classical and the post-quantum encapsulation,
  each with its length (`HybridKeyAgreement.BindingInfo`).
- Effect on stored data. A ciphertext written by 11.2.0 cannot be read by an
  earlier version. A ciphertext written by an earlier version is still read
  by default: when the tag check with the bound key fails, decryption makes
  one more attempt with the earlier derivation. The constructor overloads
  with `acceptLegacyKeyDerivation: false` refuse the earlier ciphertexts.
- K-4. On the recipient side, every defect of the ephemeral key out of a
  ciphertext raises `CryptographicException` (`HybridKeyAgreement.Agree`,
  which `PqcEnvelopedCryptoService` now uses too). The first patch
  translated a list of exception types and let two more through (an unknown
  algorithm, and a curve given as NULL); the test work found it, and commit
  `d00ce82` translates every exception of the decoder. Errors of the
  caller's own private key keep their types.
- The change adds public constructors and protected members, marks one
  protected method as obsolete, and changes which exception types a caller
  sees. It was made on the owner's decision above.

Tests (all in `Tests/Pqc/`):

- `HybridKeyBindingTests.cs`: earlier ciphertexts are read by default and
  refused in strict mode (`HybridDecryptor_Should_Decrypt_ALegacyCiphertext`,
  `HybridDecryptor_Should_Reject_ALegacyCiphertext_WhenLegacyDerivationIsRefused`,
  `PqcEnvelopedCryptoService_Should_Decrypt_ALegacyEnvelope`,
  `PqcEnvelopedCryptoService_Should_Reject_ALegacyEnvelope_WhenLegacyDerivationIsRefused`);
  an altered encapsulation of a new ciphertext is refused in every mode
  (`HybridDecryptor_Should_Reject_AReencodedEcEphemeralKey`,
  `PqcEnvelopedCryptoService_Should_Reject_AReencodedEphemeralKey`); a new
  ciphertext cannot be read with the earlier derivation
  (`HybridEncryptor_Should_NotProduceACiphertextReadableWithTheLegacyDerivation`,
  `PqcEnvelopedCryptoService_Should_NotProduceAnEnvelopeReadableWithTheLegacyDerivation`);
  the layout of the binding is computed by hand
  (`BindingInfo_Should_MatchTheDocumentedLayout_ForAKnownAnswer`).
- `HybridLegacyVectors.cs`: ciphertexts made by the code of commit
  `b0e2115`, before the key was bound, with throw-away keys.
- `PqcEnvelopeExtensionTests.cs`: the binding with each key derivation
  function of the library, and which virtual member makes the key of a new
  envelope (`NewEnvelope_Should_UseTheBoundDerivationOnly`,
  `LegacyEnvelope_Should_UseTheLegacyMembers_OnlyWhenLegacyIsAccepted`).
- `HostileKeyAndSignatureTests.cs`: the cases for the ephemeral key, named in
  rows K-1 and K-4 of the table above.
- Run for this file on 2026-12-22, on Windows, in Release, at commit
  `d00ce82`: 1007 tests passed on `net10.0` and 1031 on `net11.0`, 0 failed.
  The main session reported the same numbers. The later result of the whole
  suite is in section 12.
- Mutation checks, run again by the main session after the fixes of the
  review (`net10.0`, Windows; tests of `Tests/Pqc/` and
  `NoNetworkAccessTests`, 413 tests without a change). They were not
  repeated for this file. Number of failing tests when the code is changed:
  binding without the bytes of the classical encapsulation 26; without the
  post-quantum encapsulation 6; without the length prefixes 6; the
  decryptor makes the second attempt also in strict mode 7; the service
  does so 7; the decryptor never makes the second attempt 9; the service
  never does 8; no translation of exceptions 44; the service derives new
  keys the earlier way 33. These numbers replace those that the test agent
  reported before the review fixes.

Independent review: done on 2026-12-22 by the read-only reviewer agent for
hostile input of this project. It is not a review by a party outside the
project. Its result is recorded as the main session reported it:

- It found no way to open or alter a ciphertext of the new format through
  the second attempt.
- About 190 000 mutated ephemeral keys: none was accepted, and only
  `CryptographicException` types came out.
- The legacy vectors were confirmed against a build of commit `b0e2115`.
- The binding holds with the SP 800-108 class and both HKDF classes.

| Review finding | Grade given by the reviewer | What happened |
| --- | --- | --- |
| R-1 | Medium | An override of `DeriveKey(byte[])` alone was bypassed for new envelopes. That overload is now marked `[Obsolete]` with a message, the contract is in the class comment, and a test was added. Fixed in commit `d00ce82` |
| R-2 | Medium | The recovery of the earlier key was private, so a subclass that recovers the secrets in another way could not read earlier envelopes. `CreateLegacyKeyWrappingKeyForDecryption` is now `protected virtual`; contract documented; test added. Fixed in commit `d00ce82`. Limit that code cannot remove: a subclass written before 11.2.0 whose override of `CreateKeyWrappingKeyForDecryption` returns the earlier key cannot open what the base class writes until it is updated (class comment and `README.md`) |
| R-3 | Low | A comment promised more than the code does. Corrected in commit `b0ad808` |
| R-4 | Low | A forged input costs twice in the default mode. The second plaintext buffer of `HybridDecryptor` is removed (fixed). `PqcEnvelopedCryptoService` still runs the key agreement and the decapsulation twice for a forged or an earlier envelope, about twice the processor time. Deferred; strict mode avoids it |
| R-5 | Low; existed before | An EC ephemeral key with explicit curve parameters chosen by the sender costs 30 to 70 ms before it is refused, against 0.14 ms for an honest key (the reviewer's measurement). Deferred: refuse parameters that are not the named curve of the recipient; needs a check of compatibility with earlier ciphertexts |
| R-7 | Nit | Secrets were not zeroed on two narrow paths. Fixed in commit `d00ce82` |

No finding R-6 was reported to this file.

Remaining limits:

- The public keys of the recipient are not bound into the derivation; ML-KEM
  binds its own key inside the KEM, the classical half does not (deferred to
  12.0).
- While earlier ciphertexts are accepted, each of them keeps the property of
  K-1.
- A key derivation function of the caller (`IKeyDerivationFunction`) that
  ignores its context removes the binding in `PqcEnvelopedCryptoService`.
  That is the caller's responsibility.
- The sender side, where the caller supplies the recipient's public key, is
  not changed. A post-quantum encapsulation of a wrong length still gives
  `ArgumentException` (K-7;
  `HybridDecryptor_Should_ThrowArgumentException_ForEmptyOrWrongLengthPqcEncapsulation`).
- R-4 (the envelope part) and R-5 are deferred (`docs/hardening-plan.md`).
- Nothing was run on Linux or macOS by the reviewer, by the main session or
  for this file. The tests of the fix ran on Linux in CI later (run
  51164738911 on commit `7b4204e`; section 12); nothing ran on macOS.

Limits of these tests: the .NET SLH-DSA class was tested only on a platform
without SLH-DSA support (Windows); the exact exception types of the .NET
classes were observed on Windows, and Linux gives a subclass (section 12).
HPKE (P11) and `MlKemEnvelopedCms` (P16) are not covered by this test file.

### 6.25 Findings of the review of the released 11.2.0 (2027-01-01)

Three read-only reviewer agents of this project reviewed the released 11.2.0
on 2027-01-01, on Windows only. They graded one finding high (H1), seven
medium (M1 to M7) and the rest low. The findings, their state and a proposed
severity are in [registers/vulnerabilities.md](registers/vulnerabilities.md);
what a caller sees is in `CHANGELOG.md`, section 11.3.0. The table says which
rows of this file each finding touches. It adds no description.

| Register entry | Findings | Rows of this file | Code |
| --- | --- | --- | --- |
| HEIM-2027-001 | H1 | P16-1 | `Sources/Main/PostQuantumCryptography/MlKemEnvelopedCms.cs` |
| HEIM-2027-002 | M3 (digest policy) | P3-1 | `Sources/Main/PdfSigning/AbstractPdfSignatureValidator.cs`, `PdfValidationOptions.cs` |
| HEIM-2027-002 | M4 (time stamp and an expired signer) | P5-1 | The same two files |
| HEIM-2027-002 | M5 (an authority that does not finish its answer) | P4-1 | `Sources/Main/PdfSigning/AbstractTimestampClient.cs` |
| HEIM-2027-002 | M6 (token signature in the Bouncy Castle client) | P4-2 | `Sources/Main/PdfSigning/BouncyCastleTimestampClient.cs` |
| HEIM-2027-003 | M1 (key length of the streaming AEAD) | No row. Section 6.10 has no threat for a key that is too short | `Sources/Main/Cryptography/AbstractStreamingAesGcm.cs` |
| HEIM-2027-003 | M2 (length of FF1 input) | P7-2 | `Sources/Main/FormatPreservingEncryption/AbstractFormatPreservingEncryption.cs`, `EmailFpe.cs` |
| HEIM-2027-003 | M7 (random source of the Bouncy Castle based classes) | B5-1 | `Sources/Main/Randomization/RecommendedSecureRandom.cs` |

What this means for the rows named:

- Their residual rating is "Low" (P3-1, P4-1, P4-2, P5-1, P7-2, B5-1) or
  "Medium" (P16-1), and each rests on a treatment that the review found
  incomplete in the released 11.2.0. For that version the "Low" ratings are
  not supported. They are not changed in this update. The rows still
  describe the code of 11.2.0.
- The fixes are in the working tree of branch `cra-file` for 11.3.0 (owner's
  instruction of 2027-01-01, as the main session relayed it): not committed
  when this section was written, not merged, not released. An independent
  review of the fixes was done on 2027-01-01; it found four defects in the
  fixes, which are corrected in the same change (register, notes on the
  2027 entries). The rows
  are to be assessed again after the merge of pull request #14, against the
  committed code and its CI run, and the new row for M1 is to be written
  then.
- The low findings of the same review are listed in `docs/hardening-plan.md`,
  section "Findings of the review of the released 11.2.0 (2027-01-01)"
  (17 entries, by subject only). They are not started, are not rated here, and touch further
  rows (among them P2-1, P4, P5, P6-1, P14-1, B4-1). The same section
  records two changes of outside guidance that were read on 2027-01-01 and
  not acted on; they were not verified for this file and are not assessed
  here.
- The review was made by agents of this project. It is not a review by a
  party outside the project and not a cryptographic review.

### 6.26 Findings of the security review before 11.3.0 (2027-01-02)

The review before the release of 11.3.0, and a review of the fixes that
followed it, gave three register entries on 2027-01-02. A later review of the
PDF parser on the same day gave a fourth, HEIM-2027-007. The record is
[registers/security-reviews.md](registers/security-reviews.md), review 1;
the state of each entry is in
[registers/vulnerabilities.md](registers/vulnerabilities.md); what a caller
sees is in `CHANGELOG.md`, section 11.3.0. The table says which rows of
this file each entry touches. It adds no description and no rating.

| Register entry | Subject | Rows of this file | Code of the fix (branch `cra-file`) |
| --- | --- | --- | --- |
| HEIM-2027-004 | Processor time of hybrid decryption for a key that the sender chooses | P12-1. Section 6.14 has no threat for the processor time of one ciphertext | `Sources/Main/PostQuantumCryptography/HybridKeyAgreement.cs` |
| HEIM-2027-005 | Processor time of PDF validation for a key that the sender chooses | P2-1, P3-4; B2 for the chain step | `Sources/Main/PdfSigning/PublicKeyBounds.cs`, `PdfLimits.cs`, both validators, `AbstractPdfSignatureValidator.cs` (`BuildChain`) |
| HEIM-2027-006 | The verdict of PDF validation for a signature that carries content of its own | P2-2 | `Sources/Main/PdfSigning/AbstractPdfSignatureValidator.cs` (`ContentTypeError`) |
| HEIM-2027-007 | Processor time and memory of PDF validation and signing for one document | P1-1, P2-1, P3-4 | `Sources/Main/PdfSigning/PdfReadBudget.cs` (commit `df0be49`); `SignedDocument.cs`, `PdfSignatureBudget.cs`, `CmsBounds.cs`, `PdfStructure.cs` (`ReadFields`) |
| None (in no released version) | Processor time of the Bouncy Castle time-stamp client for one answer | P4-1 | `Sources/Main/PdfSigning/BouncyCastleTimestampClient.cs`, `MicrosoftTimestampClient.cs` |

What this means for the rows named:

- For the released 11.2.0 the treatment of each row named is incomplete in
  the point of its entry. The residual rating of P2-2 is "Medium" for
  another reason than HEIM-2027-006, and its treatment does not speak of a
  signature that carries content. No rating is changed in this update: the
  entries are not rated by the owner, and whether one of them can be used
  against an application is not established.
- HEIM-2027-007: the residual rating "Low" of P1-1 is not supported for
  11.1.0 and 11.2.0, whose limits do not bound a document. It is not changed
  in this update. The entry has a proposed severity (High), not approved. The
  record named above does not cover the review that found it. The second
  part of its fix had an independent read-only review by an agent of this
  project on 2027-01-02; its points are corrected, and no independent party
  read the corrections.
- `PublicKeyBounds` is new code that reads data from outside before a
  library gets it; section 5 has no mention of it yet.
- The fixes have a review by reading, by an agent of this project. They
  have no attacker's pass, and the corrections that followed the review
  were read by no independent party
  ([GAPS.md](GAPS.md), item G-II-3, sub-point j).
- The rows are to be assessed again after the merge of pull request #14,
  against the committed code and its CI run, together with the rows of
  section 6.25.
- Open and not rated here, by subject only: five entries of
  `docs/hardening-plan.md`, section "Findings of the security review
  before 11.3.0 (2027-01-02)".

## 7. Summary of the residual risks

| Residual | Risks |
| --- | --- |
| High | C-1 |
| Medium | P1-4, P2-1, P2-2, P2-3, P2-4, P6-2, P8-3, P9-2, P11-1, P12-3, P14-1, P15-2, P16-1, B4-1, B6-1, B6-2, B7-2, B8-1, B8-2, B8-3, B9-1 |
| Low | All other rated rows |
| Not rated | C-2; the findings of section 6.24 (the owner's grading of them is recorded there) |

State after the updates of 2026-12-22: no residual rating changed. Accepted by
the owner: B4-1, B8-2 and P4-3. Proposed, not applied: P2-3 from Medium to
Low when 11.2.0 is released; P12-3 from Medium to Low. The proposal for
P15-1 (Low to Medium) is withdrawn after the fix of K-1 in commits `886797c`
and `d00ce82`.
The ratings as a whole still wait for the owner.

State on 2027-01-01: no residual rating changed. Version 11.2.0 is released,
so the condition of the proposal for P2-3 is met; the proposal is still not
applied, because the owner has not confirmed the ratings. C-1 stays High
(its row says why). The rows that the findings of 2027-01-01 touch (P3-1,
P4-1, P4-2, P5-1, P7-2, P16-1, B5-1) keep their ratings until they are
assessed again after the merge (section 6.25).

Coverage of the tests, as supporting information: the report of run
51131762766 (artefact `code-coverage-report`, both target frameworks merged)
shows 90.5 % line coverage and 82 % branch coverage for the library (4 050 of
4 475 coverable lines; 1 706 of 2 078 branches), including generated regular
expression code. Coverage shows which code ran; it does not show that a threat
is treated.

## 8. Decisions and open items

| # | Item | Risk | State |
| --- | --- | --- | --- |
| 1 | Release 11.2.0; approve the proposed severity of both findings; publish the advisories; mark the 10.x versions as deprecated | C-1, B9-1 | Decided by the owner on 2026-12-22: one package, 11.2.0; the 10.x line is not supported and gets no fix; both findings get a public advisory after the release. Not done: the release (no date; it needs the owner's separate go-ahead), the deprecation, the advisories. The proposed severity is not approved by the owner ([registers/vulnerabilities.md](registers/vulnerabilities.md)). State on 2027-01-01: the release is done (11.2.0, 2026-12-22). Still not done: the deprecation, the advisories, the approval |
| 2 | The review of the 19 code scanning alerts and its result | C-2 | Read on 2026-12-22; a proposal was made ([00-inventory.md](00-inventory.md), section 6.3). Done: the line of `cleanup.ps1` is removed on this branch (commit `03e6006`); 15 DevSkim alerts were dismissed on 2026-12-22 with a reason each (owner's instruction; read back with `gh api`). Open: 4 alerts until after the merge. The 3 CodeQL alerts are expected to close then (not verified); the alert of `cleanup.ps1` is to be dismissed as fixed. State on 2027-01-01: done. No alert is open (row C-2) |
| 3 | Default of PDF validation | P2-3, P2-4 | Done for 11.2.0 on the owner's decision of 2026-12-22 (commit `49fa812`): the certificate chain is checked by default; integrity-only validation is the explicit opt-out. Independent review: done on 2026-12-22 (section 12). Revocation checking stays off by default (P2-4, unchanged). Released in 11.2.0 on 2026-12-22 (corrected on 2027-01-01) |
| 4 | Time-stamping over `http` and without a check of the authority at signing time | P4-3 | Accepted by the owner on 2026-12-22, and documented (row P4-3) |
| 5 | Associated data and a versioned wire format for AEAD and streaming | P8-3, P9-4 | Queued in `docs/hardening-plan.md` (12.0); needs the owner's go-ahead |
| 6 | Context binding of the hybrid key derivation | P15-2 | Binding to both encapsulations: done for 11.2.0 in commits `886797c` and `d00ce82` (owner's decision of 2026-12-22; tested; independent review done; released in 11.2.0 on 2026-12-22). Binding the public keys of the recipient: deferred by the owner to 12.0 with a versioned format. X-Wing and context strings: queued in `docs/hardening-plan.md`; needs the owner's go-ahead |
| 7 | `MlKemEnvelopedCms` is not authenticated: verified, documented on the class and pinned by tests on 2026-12-22. An authenticated envelope (CMS AuthEnvelopedData) is not offered by the .NET class used | P16-1 | Documented; a different construction is product work and needs the owner's go-ahead |
| 8 | Hostile-input tests for keys and signatures; known-answer vectors (ACVP, RFC 9106, RFC 9180); a test for `BouncyCastleRandom` | P11-1, P12-1, P12-3, P13-1, P13-2, B5-1 | Hostile-input tests for keys, signatures and encapsulations: done on 2026-12-22 as tests that record the current behaviour (`Tests/Pqc/HostileKeyAndSignatureTests.cs`; owner's approval; no product change). Their findings are row 14. The rest is partly queued in `docs/hardening-plan.md` ("Test vectors"; the fuzz harness named there is for the PDF parser only) and needs the owner's go-ahead |
| 9 | Evaluation of DocMDP and FieldMDP, long-term validation, streaming validation | P2-1, P2-2, P2-4 | Queued in `docs/hardening-plan.md`. A limit on the document size was added for 11.2.0 (P2-1); validation still holds the document in memory |
| 10 | Conditions of use for the user information: what the signer sees, what `IsValid` says about the signer, discard of streaming output after a failure, storage of the HSS/LMS state, one key for one context, message limits, rehash of old password records | P1-4, P2-3, P6-2, P8-3, P8-4, P9-2, P14-1 | Done in [05-user-information.md](05-user-information.md), item 5 (task T8). Since commit `49fa812` the conditions that were only there are also in the documentation comments and in `README.md`, section "Conditions of secure use" |
| 11 | Lock file or package source mapping for the build | B6-2 | Open |
| 12 | Branch protection, default token permission, two-factor authentication | B8-1 | Two-factor authentication: on for the GitHub account and the nuget.org account (owner's statement of 2026-12-22, not verified). Branch protection and the default token permission: set on 2026-12-22 on the owner's instruction and read back for this file (row B8-1). Open: no second reviewer (one maintainer); the `evidence` job and the CodeQL checks are not required; tags are not protected. The owner has not decided on these |
| 13 | Accept the residual risks B4-1 and B8-2 | B4-1, B8-2 | Accepted by the owner on 2026-12-22 |
| 14 | The nine findings of the key and signature tests (section 6.24) | P10-1, P12-1, P12-3, P13-1, P13-2, P15-1, P15-2, B4-1 | Decided by the owner on 2026-12-22 (third message): fix everything from medium upward now, in this pull request; the minor findings wait and are written down as work to do. K-1 and K-4: fixed in commits `886797c` and `d00ce82`, tested, independent review done. K-2, K-3, K-5, K-6, K-7, K-8, K-9: deferred. The review of the fix left three more deferred points (recipient's public keys, R-4, R-5). The list of work is in `docs/hardening-plan.md`, section "Deferred findings of the key and signature tests (2026-12-22)", and each entry needs the owner's go-ahead. A severity is proposed for the fixed findings (CVSS 4.0 base score 6.3, Medium) and "Low" for the seven deferred ones; the proposal is the main session's and the owner has not approved it. Not decided: whether the fixed findings get an advisory ([registers/vulnerabilities.md](registers/vulnerabilities.md), HEIM-2026-003) |
| 15 | A repository test that validation with default options sends no request; a review of chain building on Linux and macOS and on `net11.0`; hostile time-stamp tokens | B2-1, P2-5, P5-1, P5-2 | The test: done in commit `97dc89d` (`Tests/PdfSigning/NoNetworkAccessTests.cs`; owner's instruction of 2026-12-22). Open: the same observation for the chain of a time-stamp token; a review of chain building on Linux and macOS; hostile time-stamp tokens. Test work in the product repository; needs the owner's go-ahead |
| 16 | The findings of the review of the released 11.2.0 (section 6.25): HEIM-2027-001, HEIM-2027-002, HEIM-2027-003 | P3-1, P4-1, P4-2, P5-1, P7-2, P16-1, B5-1; no row for M1 | Owner's instruction of 2027-01-01 (as the main session relayed it; not verified): fix the high and the medium findings in pull request #14. State on 2027-01-01: fixed in the working tree for 11.3.0, with tests; not committed, not merged, not released; an independent review of the fixes is in progress. The merge and the publication each need the owner's go-ahead. A severity is proposed for each entry and not approved. Not decided: advisories. The low findings are not started and each needs the owner's go-ahead (`docs/hardening-plan.md`). After the merge: assess the rows again |
| 17 | The register entries of 2027-01-02 (section 6.26): HEIM-2027-004, HEIM-2027-005, HEIM-2027-006, HEIM-2027-007 | P1-1, P2-1, P2-2, P3-4, P4-1, P12-1, B2; no row for the processor time of a hybrid ciphertext | Owner's instruction of 2027-01-02 (as the main session relayed it; not verified): fix findings 1 to 4 of the review before 11.3.0, which covers HEIM-2027-004 and HEIM-2027-005. No decision of the owner is recorded for HEIM-2027-006. State on 2027-01-02: all three fixed in the working tree for 11.3.0, with tests; not committed, not merged, not released. None is rated. A review of the fixes by reading is done; no attacker's pass; the corrections after the review have no independent read. Later that day: these three fixes are committed (`673ff9c`). HEIM-2027-007: first part of the fix committed (`df0be49`), second part in the working tree; severity proposed, not approved; the second part had an independent read-only review that day, and its points are corrected (register notes). Not decided: advisories. After the merge: assess the rows again |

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
| (2)(i) | No negative impact on the availability of other services | Yes, in part | The only outbound traffic is one request for each time-stamp, and what certificate chain building does when the integrator allows downloads or revocation checks (P4, B2-1). Chain building itself runs by default from 11.2.0; since commit `97dc89d` a test observes that it sends no request with default options (B2-1, with what the test does not cover). |
| (2)(j) | Limited attack surface | Yes | No listening interface; network features off by default; experimental interfaces are marked ([00-inventory.md](00-inventory.md), section 4.1; P11-1, P16-1) |
| (2)(k) | Reduced impact of an incident | Yes, in part | Zeroing of key buffers (B4-1), fixed limits (P1-1), `unsafe` code in two files only, which hold the system calls and the pages of `ProtectedSecret` (`Sources/Main/Primitives/UnsafeNativeMethods.cs`, `Sources/Main/Primitives/SecretPages.cs`; `Tests/InteropBoundaryTests.cs` fails for a third file; before 2027-01-01 the library had none). The library runs with the rights of the application and cannot isolate itself. |
| (2)(l) | Recording and monitoring of security events | No | The library has no log and no long-running activity; it reports results and errors to the caller, which decides what to record. The return values are in P2 (`PdfSignatureInfo.Errors`). |
| (2)(m) | Secure removal of data and settings | No | The library keeps no data and no settings. Temporary files are deleted after use (B3-1). |

Confirmed by the owner on 2026-12-22: the three "No" rows, points (2)(d),
(2)(l) and (2)(m), do not apply to this product. This is the owner's reading.
The Commission guidance does not name a library as an example for these
points, so the reasoning is not backed by a published reading.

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
- CI on commit `0153e95`, the newest product commit of the second update:
  run 51146982144 (workflow "Tests", success on Linux and Windows; the macOS
  job is switched off) and run 51146982080 ("CRA evidence", success, Linux):
  866 tests passed on `net10.0` and 890 on `net11.0`, 0 failed, on both
  systems. Runs 51146324678 and 51146324734 on commit `fc8e800` failed on
  Linux: three key tests pinned the exact type `CryptographicException`, and
  Linux throws a private subclass (`OpenSslCryptographicException`); commit
  `0153e95` corrected the tests to accept the base type.
- Independent review of the validator change of commit `49fa812`: done on
  2026-12-22 by a read-only reviewer agent of this project, on Windows and
  `net10.0`. It is not a review by a party outside the project. Its result
  is recorded here as reported by the main session:
  - No path was found where default options give `IsValid == true` for an
    untrusted signer. Checked: all three overloads with null options,
    `TrustedCertificates` null or empty, no embedded certificate, a
    look-alike of a trusted certificate, several signatures.
  - One defect was found and fixed in the same commit (row P2-5).
  - Mutation: ten checks were removed in turn and a test failed each time,
    with one exception. With only the certificate limit removed the test
    still passes, because the `catch` in `BuildChain` covers it; with the
    limit and the `catch` both removed it fails (on Windows).
  - A probe of the reviewer, which is not a test in the repository: with
    default options no connection attempt reached AIA, OCSP or CRL addresses
    on a loopback listener (Windows only). Since commit `97dc89d` a
    repository test observes the same (row B2-1).
  - Not reviewed or not verified: chain building on Linux and macOS
    (exception types, cost with many certificates of one name, downloads on
    macOS), `net11.0`, hostile time-stamp tokens.
- The review and the mutation were not repeated for this file. Checked for
  this file on 2026-12-22, locally on Windows: the tests named in rows P2-1,
  P2-3 and P2-5 exist, and `Tests/Pqc/HostileKeyAndSignatureTests.cs` passes
  with 232 tests on `net10.0` and 243 on `net11.0`.
- Commits `886797c`, `b0ad808` and `d00ce82` (hybrid encryption, findings
  K-1 and K-4; documentation comments): the whole suite was run for this
  file on 2026-12-22 on Windows, in Release, at commit `d00ce82`: 1007
  tests passed on `net10.0` and 1031 on `net11.0`, 0 failed. CI for these
  commits: see the checks of pull request #9; no run of them was read for
  this file at that time, and nothing was run on Linux or macOS (the next
  point names the later run). The independent review
  and the mutation checks of the fix are recorded in section 6.24 as they
  were reported; they were not repeated for this file. The counts of 232
  and 243 tests above are those of commit `0153e95`.
- Commits `97dc89d`, `b6443eb`, `03e6006` and `7b4204e` (the fourth update):
  the whole suite was run for this file on 2026-12-22 on Windows, in
  Release, at commit `7b4204e`: 1011 tests passed on `net10.0` and 1035 on
  `net11.0`, 0 failed; the main session reported the same numbers. CI on
  that commit, read for this file on 2026-12-22: run 51164738911 ("Tests")
  ended with success on Linux and on Windows, with 1011 and 1035 tests
  passed in each job and the macOS job skipped; run 51164738924 ("CRA
  evidence") ended with success. Nothing was run on macOS.
- The seventh update (2027-01-01) ran no test and repeated no review. The
  findings of section 6.25 are recorded as the main session and
  `docs/hardening-plan.md` state them; the reports of the three reviewers
  were not read. Read for this file: the changed files in the working tree
  (`git status`, `git diff`), the names of the new tests, `CHANGELOG.md`,
  section 11.3.0, and the facts of the release of 11.2.0. The reviewers ran
  on Windows only. The fixes have no CI run, and the ML-KEM path of
  `MlKemEnvelopedCms` is stated not to run on the CI runners (row P16-1).
- That a review of a released version found eight findings from medium
  upward in code that this file rated "Low" or "Medium" is a limit of this
  assessment: the ratings were made from the code and the tests by one
  session, and were not confirmed.
- The ratings are qualitative and were not checked against incident data.
- The process controls of B8 and B9 have not been used in a real case.
