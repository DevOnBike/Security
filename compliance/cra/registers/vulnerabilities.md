# Vulnerability register

Task T4 of [CRA-TASK.md](../CRA-TASK.md). One row per report or finding, also
when it is declined. The process is in
[07-vulnerability-handling.md](../07-vulnerability-handling.md).

Rules:

- Add the row on the day the report arrives.
- Until the fix is released, a row holds only the identifier, the dates and
  the state. Details stay in the private GitHub advisory.
- Never delete a row. Correct it and say so in the notes.

| id | Date reported | Source | Affected versions | Severity | Decision | Fix version | Advisory link |
| --- | --- | --- | --- | --- | --- | --- | --- |
| HEIM-2026-001 | 2026-12-20 | Internal review of `master` after the 11.1.0 release (`docs/hardening-plan.md`, stage 1) | 11.1.0 (PDF signing and validation) | Proposal, not approved by the owner: CVSS 4.0 base score 8.7 (High). See "Proposed severity" | Fix. State on 2027-01-01 (corrected that day; until then the row said "not released yet"): fixed in 11.2.0, with tests (pull request #9), and released on 2026-12-22. Open: the advisory and the owner's approval of the proposed score | 11.2.0, released on 2026-12-22 | None. Owner's decision of 2026-12-22: a public GitHub security advisory after 11.2.0 is on nuget.org. Not published on 2027-01-01 |
| HEIM-2026-002 | 2026-12-20 | The same review (`docs/hardening-plan.md`, stage 2) | Not determined: password hashers and `EmailFpe` in 11.1.0 and earlier. The first affected version was not looked for | Proposal, not approved by the owner: CVSS 4.0 base score 6.9 (Medium). See "Proposed severity" | Fix in 11.2.0. No fix for the 10.x and 0.0.x lines, which are not supported (owner's decision of 2026-12-22). State on 2027-01-01 (corrected that day; until then the row said "not released yet"): fixed in 11.2.0, with tests (pull request #9), and released on 2026-12-22. Open: the advisory and the owner's approval of the proposed score | 11.2.0, released on 2026-12-22 | None. Owner's decision of 2026-12-22: a public GitHub security advisory after 11.2.0 is on nuget.org. Not published on 2027-01-01 |
| HEIM-2026-003 | 2026-12-22 | Tests added on this branch (`Tests/Pqc/HostileKeyAndSignatureTests.cs`, commits `fc8e800` and `0153e95`) | K-1 and K-4: the versions that contain `HybridEncryptor`, `HybridDecryptor` or `PqcEnvelopedCryptoService`, up to 11.1.0; the first such version is not determined. The seven deferred findings: not determined | Proposal of the main session, not approved by the owner: CVSS 4.0 base score 6.3 (Medium) for K-1 and K-4; "Low", without a score, for the seven deferred findings. See "Proposed severity". Owner's grading of 2026-12-22, as relayed: two findings "from medium upward", seven "minor" | Owner's decision of 2026-12-22: fix the two (K-1, K-4) in this pull request; defer the seven (`docs/hardening-plan.md`). State on 2027-01-01 (corrected that day; until then the row said "not released yet"): K-1 and K-4 are fixed in 11.2.0, with tests (pull request #9), and released on 2026-12-22. Open: the owner's approval of the proposed score, and the seven deferred findings, whose behaviour is in the released 11.2.0. Not decided: whether the fixed findings get an advisory | 11.2.0, released on 2026-12-22, for K-1 and K-4 (commits `886797c` and `d00ce82`; tested; independent review done on 2026-12-22). None for the seven deferred findings | None |
| HEIM-2027-001 | 2027-01-01 | Internal review of the released 11.2.0 (`master`) by three read-only reviewer agents of this project, run on Windows only (`docs/hardening-plan.md`, section "Findings of the review of the released 11.2.0 (2027-01-01)", finding H1) | 11.2.0 and the earlier versions that contain `MlKemEnvelopedCms`, in the `net11.0` build only (experimental API). The first affected version was not determined | Reviewers' grade: high. Proposal, not approved by the owner: CVSS 4.0 base score 8.3 (High). See "Proposed severity" | Owner's instruction of 2027-01-01 (as the main session relayed it; not verified): fix in the open pull request #14. State on 2027-01-01: the fix and its tests are in the working tree of branch `cra-file`; not committed when this row was written, not merged, not released. Open: the result of the independent review of the fix, CI for the commit, the merge and the publication (each needs the owner's go-ahead), the owner's approval of the proposed score. Not decided: whether the entry gets an advisory | 11.3.0, not released | None |
| HEIM-2027-002 | 2027-01-01 | The same review (findings M3, M4, M5, M6) | 11.2.0 and the earlier versions that contain PDF signature validation or the RFC 3161 time-stamp clients. The first affected version of each finding was not determined | Reviewers' grade: medium, for each of the four. Proposal, not approved by the owner: CVSS 4.0 base score 8.2 (High) for M4. See "Proposed severity" | The same instruction and the same state as HEIM-2027-001 | 11.3.0, not released | None |
| HEIM-2027-003 | 2027-01-01 | The same review (findings M1, M2, M7) | 11.2.0 and the earlier versions that contain the streaming AES-GCM classes, the FF1 classes or `RecommendedSecureRandom`. The first affected version of each finding was not determined | Reviewers' grade: medium, for each of the three. Proposal, not approved by the owner: CVSS 4.0 base score 6.9 (Medium) for M2; 6.0 to 8.2 for M7, by assumption. See "Proposed severity" | The same instruction and the same state as HEIM-2027-001 | 11.3.0, not released | None |
| HEIM-2027-004 | 2027-01-02 | Security review before the release of 11.3.0, part 1 ([security-reviews.md](security-reviews.md), review 1, finding 2) | 11.2.0 (the reviewer's statement, as the main session relayed it), in the classes `HybridDecryptor` and `PqcEnvelopedCryptoService`. The earlier versions that contain these classes were not examined; the first affected version was not determined | Not rated: the owner did not rate it. Reviewer's grade: medium. No severity is proposed in this file | Owner's instruction of 2027-01-02 (typed in the main session, as the main session relayed it; not verified): fix findings 1 to 4 of the review. That instruction is the triage decision. State later on 2027-01-02 (corrected that day; until then the row said "open. No triage decision, no fix, no go-ahead for a fix"): the fix and its tests are in the working tree of branch `cra-file`; not committed when this row was written, not merged, not released. Open: an independent review of the fix (none is complete), the result of the mutation runs, the full test suites and CI for this state, the merge and the publication (each needs the owner's go-ahead). Not decided: whether the entry gets an advisory | 11.3.0, not released | None |
| HEIM-2027-005 | 2027-01-02 | The same review (finding 3) | 11.2.0 (the same statement), in `BouncyCastlePdfSignatureValidator`. The earlier versions that contain PDF signature validation were not examined; the first affected version was not determined | Not rated: the owner did not rate it. Reviewer's grade: medium. No severity is proposed in this file | The same instruction and the same state as HEIM-2027-004 (corrected later on 2027-01-02; until then the row said "open. No triage decision, no fix, no go-ahead for a fix") | 11.3.0, not released | None |
| HEIM-2027-006 | 2027-01-02 | The review of the fixes for findings 1 to 4 of the security review before 11.3.0, by the agent `reviewer` of this project (its point 1, which it suspected and did not run; [security-reviews.md](security-reviews.md), section 1.12). A test of the main session then showed it | 11.2.0, in PDF signature validation (the main session's statement). The earlier versions that contain PDF signature validation were not examined; the first affected version was not determined | Not rated: the owner did not rate it, and no severity is proposed in this file. The reviewer's labels are in the notes | No decision of the owner for this finding was relayed: the owner's instruction of 2027-01-02 names findings 1 to 4. The main session fixed it with the other points of that review. State on 2027-01-02: the fix and its test are in the working tree of branch `cra-file`; not committed when this row was written, not merged, not released. Open: the owner's decision and rating, an independent review of the fix (none was made), the full test suites and CI for this state, the merge and the publication. Not decided: whether the entry gets an advisory | 11.3.0, not released | None |
| HEIM-2027-007 | 2027-01-02 | Internal, as the main session relayed it: the review of the PDF parser of 11.3.0 before the release, an independent read-only review of its first correction, and a measurement of the signature check by the main session | 11.1.0 and 11.2.0, in PDF validation and signing. 11.1.0 is the first affected version: 11.0.0 has no PDF signing. Determined on 2027-01-02 (notes) | Proposal, not approved by the owner: CVSS 4.0 base score 8.7 (High). See "Proposed severity" | Owner's decision of 2027-01-02 (typed in the main session, as the main session relayed it; not verified): one entry for these findings, with a proposed score. State on 2027-01-02: the first part of the fix is in commit `df0be49`, pushed to branch `cra-file` (pull request #14); the second part and its tests follow it on the same branch. Not merged, not released. Open: an independent read of the last corrections, CI for the second part, the merge and the publication (each needs the owner's go-ahead), the owner's approval of the proposed score. Not decided: whether the entry gets an advisory or a CVE identifier | 11.3.0, not released | None |

## Notes

- **HEIM-2026-001** groups the findings in the PDF parser, signer and
  validator: missing limits on nesting, counts and decompression; exception
  types other than the documented ones; a validator verdict that did not
  account for all bytes of the document; no policy against weak algorithms or
  unsuitable certificates; network access triggered by a document. The fixes
  and their tests are on this branch (`Sources/Main/PdfSigning/`,
  `Tests/PdfSigning/HostileInputTests.cs`).
- **HEIM-2026-002** groups the findings in the password hashers and
  `EmailFpe`: no bound on lengths and work factors read from a stored record,
  options not validated, a broad `catch` that hid failures, and e-mail
  addresses the cipher could produce but not parse back. The fixes and their
  tests are on this branch (`Sources/Main/Hashing/`,
  `Sources/Main/FormatPreservingEncryption/EmailFpe.cs`,
  `Tests/Hashing/HostileRecordTests.cs`,
  `Tests/FormatPreservingEncryption/EmailFpeTests.cs`).
- **HEIM-2026-003** groups nine behaviours that the tests named in the row
  recorded. It is not established whether one of them is a vulnerability.
  Owner's decision of 2026-12-22 (third message, relayed by the main
  session, not verified): fix everything from medium upward now, in this
  pull request; the minor findings wait and are written down as work to do.
  K-1 and K-4 are fixed in commits `886797c` and `d00ce82`. The fix has
  tests (`Tests/Pqc/HybridKeyBindingTests.cs`,
  `Tests/Pqc/PqcEnvelopeExtensionTests.cs`,
  `Tests/Pqc/HostileKeyAndSignatureTests.cs`), and an independent review by
  a reviewer agent of this project is done; its findings and what happened
  with each are in section 6.24 of the risk assessment. The suite passed
  locally on Windows at commit `d00ce82` (1007 tests on `net10.0`, 1031 on
  `net11.0`); for CI see the checks of pull request #9. Nothing was run on
  Linux or macOS by the reviewer. The fix of K-1 changes the format of
  hybrid ciphertexts
  ([05-user-information.md](../05-user-information.md), item 8(b)). K-2,
  K-3, K-5, K-6, K-7, K-8 and K-9 are deferred and not started
  (`docs/hardening-plan.md`, section "Deferred findings of the key and
  signature tests (2026-12-22)"); their behaviour stays in 11.2.0. The row
  stays open until the deferred findings are closed or accepted. The list is in
  [02-risk-assessment.md](../02-risk-assessment.md), section 6.24. The test
  file, which is on a public branch, describes each behaviour, and section
  6.24 repeats that at the request of the main session. If a later triage finds
  that one of them is a vulnerability, this is again against the rule above;
  it is recorded here as it happened. No private advisory exists for the
  row.
- Rows HEIM-2026-001 and HEIM-2026-002 were found by review, not reported from outside, and no
  exploitation is known. They were described on public branches and in the
  former pull request #8 before a fixed version existed. That is against the
  rule above, which was written afterwards; it is recorded here as it
  happened.
- Correction of 2026-12-22. An earlier note said that the 10.x line is in
  support and that HEIM-2026-002 therefore needs a fix in that line. The
  owner withdrew that on the same day (second round of answers): the 10.x
  line is not supported, and the fixes are not backported
  (`09-support-period.md`, section 1.1). Users of 10.x and 0.0.x move to
  11.2.0 or later, which also targets `net10.0`. Nobody checked how much the
  public API changed between 10.x and 11.x. The 10.x versions on nuget.org
  keep the weaknesses of HEIM-2026-002; the owner will mark them as
  deprecated on nuget.org when 11.2.0 is released (not done yet). Read on
  2027-01-01, ten days after the release: still not done (see the
  correction of 2027-01-01 below).
- Correction of 2027-01-01. Until that day this file said that version
  11.2.0 is not released and that no date is set, and the rows of the three
  entries of 2026 said "not released yet". That was true when it was
  written and is wrong since the evening of 2026-12-22. Read for this file
  on 2027-01-01:
  - Pull request #9 was merged into `master` on 2026-12-22 at 21:27 UTC as
    one commit, `7a10fc7` (`gh pr view 9`; `git log origin/master`).
  - Run 51174842972 of the workflow "nuget.org"
    (`.github/workflows/publish-nuget.yml`), started by hand on `master` at
    that commit on 2026-12-22 at 21:30 UTC, ended with success in all five
    jobs, the jobs "Push to nuget.org" and "GitHub release with the
    evidence" among them.
  - nuget.org lists version 11.2.0
    (`https://api.nuget.org/v3-flatcontainer/devonbike.heimdall/index.json`);
    its registration entry gives 2026-12-22, 21:32 UTC, as the time of
    publication.
  - The GitHub release `v11.2.0` exists (published on 2026-12-22 at
    21:33 UTC; the tag points at `7a10fc7`), with eight assets: the package,
    `SHA256SUMS.txt`, the provenance, two SBOMs, two files of the scan
    report and the test report. What was checked in them is in
    [evidence/README.md](../evidence/README.md), section 3.
  - Who gave the go-ahead for the publication is not recorded in the
    repository and was not verified.
- State of HEIM-2026-001 and HEIM-2026-002 on 2026-12-22, in plain words:
  both are fixed in the code of 11.2.0, and the fixes have tests. Neither
  fix is in a released version. What is open for both: the release, the
  advisory, and the owner's approval of the proposed score.
  State on 2027-01-01: both fixes are in the released 11.2.0. Open for
  both: the advisory and the owner's approval of the proposed score. The
  versions 11.1.0 and earlier stay on nuget.org with the weaknesses, and
  none of them is marked as deprecated: on 2027-01-01 the registration
  entries of nuget.org
  (`https://api.nuget.org/v3/registration5-gz-semver2/devonbike.heimdall/index.json`)
  show no deprecation for any of the twelve versions.
- Time from finding to fixed release, for the targets of
  [07-vulnerability-handling.md](../07-vulnerability-handling.md),
  section 3: HEIM-2026-001 and HEIM-2026-002 were found on 2026-12-20 and
  the fixed version was on nuget.org on 2026-12-22, two days later. That is
  inside the target for each proposed severity (30 days for high, 90 days
  for medium). The date of the triage decision, from which the targets
  count, is not recorded; it cannot be earlier than the finding. The targets
  themselves were set on 2026-12-22.
- Owner's decisions of 2026-12-22 on disclosure: HEIM-2026-001 and
  HEIM-2026-002 each get a public
  GitHub security advisory after 11.2.0 is on nuget.org (Annex I, Part II,
  point (4)). Drafts are prepared for the owner, who publishes them. On
  2026-12-22 `gh api repos/DevOnBike/Security/security-advisories` returned
  an empty list, so no advisory exists on GitHub yet. No CVE identifier is
  recorded.
  Read again on 2027-01-01, after the release: the same query returns an
  empty list. No advisory is published, and the query shows no draft.
  Whether a draft exists outside GitHub is not known.
- The proposed severity of the six entries (below) is not approved by the
  owner. The affected versions of HEIM-2026-002 are not determined, and the
  first affected version of HEIM-2026-003 and of the three entries of 2027
  is not determined.
  Added on 2027-01-02: the register has eight entries since that day. The
  two new ones, HEIM-2027-004 and HEIM-2027-005, have no proposed severity
  and no first affected version ("The entries of 2027-01-02" below).
  Later on 2027-01-02 their fixes were written; they are not committed when
  this is written and not released ("The entries of 2027-01-02, after the
  fixes" below).
  Later still that day the register got its ninth entry, HEIM-2027-006,
  from the review of those fixes ("The entries of 2027-01-02, after the
  review of the fixes" below). It has no proposed severity and no first
  affected version either.
  The tenth entry of the same day, HEIM-2027-007, has a proposed severity,
  not approved, and a first affected version ("HEIM-2027-007" below).
- No report has been received from outside the project (the same query, read
  on 2026-12-22 and again on 2027-01-01, and on 2027-01-02). The mailbox of
  the e-mail contact was not read for this file.

### The entries of 2027-01-01

- **Source.** On 2027-01-01 three read-only reviewer agents of this project
  reviewed the released 11.2.0 (`master`): the symmetric code, the
  post-quantum code and the PDF code. They ran on Windows only. They graded
  one finding high (H1), seven medium (M1 to M7) and the rest low. This is
  recorded as the main session relayed it and as
  `docs/hardening-plan.md` states it; the reports of the reviewers were not
  read for this file. The findings were not reported from outside, and no
  exploitation is known.
- **Grouping.** HEIM-2027-001 is H1. HEIM-2027-002 is M3, M4, M5 and M6.
  HEIM-2027-003 is M1, M2 and M7. The grouping was given by the main
  session.
- **HEIM-2027-001** (H1): `MlKemEnvelopedCms.Decrypt` did not use the key of
  the given certificate only (`CHANGELOG.md`, section 11.3.0). Code:
  `Sources/Main/PostQuantumCryptography/MlKemEnvelopedCms.cs`. Tests:
  `Tests/Pqc/MlKemEnvelopedCmsTests.cs`
  (`Decrypt_Should_RefuseAnEnvelopeThatHasNoMlKemRecipient`,
  `Decrypt_Should_RefuseAnEnvelopeForAnotherMlKemCertificate_OnSupportedPlatforms`,
  `Decrypt_Should_ValidateArguments`). The class exists only in the
  `net11.0` build and is marked experimental (`SYSLIB5006`).
- **HEIM-2027-002** (M3 to M6): PDF signature validation and RFC 3161 time
  stamps. M3: the policy against weak digests could be passed. M4: a time
  stamp with an earlier time made an expired signer certificate valid. M5:
  a time-stamp authority that did not finish its answer blocked the call.
  M6: the Bouncy Castle time-stamp client accepted a token whose signature
  did not verify. Code: `Sources/Main/PdfSigning/AbstractPdfSignatureValidator.cs`,
  `AbstractTimestampClient.cs`, `BouncyCastleTimestampClient.cs`,
  `PdfValidationOptions.cs`. Tests: `Tests/PdfSigning/HostileInputTests.cs`
  (`Validate_Should_RejectAWeakDigestWrittenUnderAnotherName`,
  `Validate_Should_AcceptOnlyTheListedDigests`) and
  `Tests/PdfSigning/PdfTimestampTests.cs`
  (`Validate_Should_NotLetABackDatedTimestamp_MakeAnExpiredSignerValid`,
  `Sign_Should_GiveUp_WhenTheAuthorityDoesNotFinishItsAnswer`,
  `Client_Should_ReturnOnlyTokensWhoseSignatureVerifies_WhateverDamageTheAnswerHas`,
  and others).
- **HEIM-2027-003** (M1, M2, M7): M1: the streaming AES-GCM classes
  accepted an empty or short key. M2: FF1 had no useful upper length. M7:
  the random source of the Bouncy Castle based classes read the operating
  system one time only. Code:
  `Sources/Main/Cryptography/AbstractStreamingAesGcm.cs`,
  `Sources/Main/FormatPreservingEncryption/AbstractFormatPreservingEncryption.cs`,
  `EmailFpe.cs`, `Sources/Main/Randomization/RecommendedSecureRandom.cs`.
  Tests: `Tests/Cryptography/StreamingAesGcmTests.cs`
  (`EncryptDecrypt_Should_RefuseAKeyBelow256Bits_BeforeTheyTouchAStream`),
  `Tests/FormatPreservingEncryption/FpeTests.cs`
  (`CreditCardFpe_Should_BoundTheLength`), `EmailFpeTests.cs`,
  `Tests/Randomization/RecommendedSecureRandomTests.cs`
  (`Instance_Should_NotRepeatItsOutput_InACopyOfTheProcessState`).
- **What a caller sees.** Each fix can turn a call that worked into an
  exception, or a result "valid" into "not valid". The list is in
  `CHANGELOG.md`, section 11.3.0, "Read before you update". No data format
  changed, as that section states.
- **Affected versions.** All eight findings are in the released 11.2.0
  (the reviewers read `master` at that version). For earlier versions the
  first affected version of each finding was not determined. The 10.x and
  0.0.x lines are not supported and get no fix (owner's decision of
  2026-12-22).
- **State on 2027-01-01, read for this file.** The changes are in the
  working tree of branch `cra-file`: `git status` shows the product files
  and test files named above as changed and not committed, with two new
  test files (`Tests/PdfSigning/CmsForge.cs`,
  `Tests/Randomization/RecommendedSecureRandomTests.cs`). The version in
  `Sources/Main/Main.csproj` was 11.2.1 since commit `96e4129` and is 11.3.0 since
  2027-01-02. Pull request
  #14 is open; its head is commit `29e4887`, which does not hold the fixes.
  nuget.org listed no version after 11.2.0 on 2027-01-01. The names of the tests above were read in the
  working tree; they can change before the commit.
- **Verification, as the main session recorded it on 2027-01-01 before the
  commit.** The whole suite passed locally on Windows after a complete
  rebuild: 1159 tests on `net10.0` and 1187 on `net11.0`. The suite of
  `net11.0` (1187 tests) also passed in a Linux container
  (`mcr.microsoft.com/dotnet/sdk:11.0-alpine`, OpenSSL 3.5.10), where the
  ML-KEM tests of `MlKemEnvelopedCms` execute; the image has no .NET 10
  runtime, so `net10.0` did not run there. In that container the earlier
  call decrypted an RSA envelope with a key found in the certificate store
  of the user, and the fixed class refused it. 35 mutation runs (the fix
  taken out or weakened, one at a time): in each at least one new test
  failed. Two of the first runs proved nothing, because the mutation left
  the new check in place, and were repeated.
- **Independent review of the fixes, 2027-01-01.** Two read-only agents of
  this project reviewed the working tree. The first attacked the fixes and
  reported four defects in them, which are corrected in the same change:
  the weak-algorithm policy did not look at the time-stamp token (digest,
  imprint hash, key and key usage of the authority), and the two validators
  disagreed there; a token that states a time in the future made a
  certificate valid before its time; the size rule for keys was asked of RSA
  and EC keys only; on a real connection the synchronous time-stamp call
  returned an answer that was complete after the limit. A fifth point of
  that review is not corrected and is recorded in `docs/hardening-plan.md`
  (`MlKemEnvelopedCms.Decrypt` tries only the first recipient that names
  the certificate). The second agent judged the tests: it found nine gaps
  in them (among them: no test showed that a valid time stamp still moves
  the check of the signer, and one test could not fail); eight are closed
  and shown by a mutation run each, and one is not: the ML-KEM tests report
  "passed", not "skipped", where the platform cannot run them. Not
  corrected and stated in the documentation of `RequestTimeout`: the
  synchronous time-stamp call can end up to two seconds after its limit.
  The review of the corrections themselves was not repeated by an
  independent agent.
- **Not known or not done on 2027-01-01.** The CI run of the commit that
  holds the fixes: see the checks of pull request #14. The ML-KEM path of
  `MlKemEnvelopedCms` cannot run on the CI runners if their OpenSSL is
  older than 3.5 (not verified), so CI may not show the fix of H1 at work.
  Nothing ran on macOS. The merge of pull
  request #14 and the publication of 11.3.0 each need the owner's go-ahead;
  no go-ahead for either was relayed to this file. Not decided: whether the
  three entries get an advisory, and whether a CVE identifier is requested.
  No private advisory exists for them (query of 2027-01-01).
- **Time targets.** The targets of
  [07-vulnerability-handling.md](../07-vulnerability-handling.md),
  section 3, count from the triage decision, which is the owner's
  instruction of 2027-01-01: a fixed release by 2027-01-31 for severity
  high, and by 2027-04-01 for severity medium. Which target applies to
  HEIM-2027-002 depends on the severity that the owner approves: the
  reviewers' grade is medium and the proposed score is high.
- **The low findings have no row.** `docs/hardening-plan.md` lists them in
  the same section (13 entries; the main session gave their number as about
  15). Each is not started and needs the owner's go-ahead. They stay in
  11.3.0. It is not established whether one of them is a vulnerability.
- **The rule of this file was not kept, again.** The rule above says that a
  row holds only the identifier, the dates and the state until the fix is
  released, and
  [07-vulnerability-handling.md](../07-vulnerability-handling.md),
  section 4, says that a fix is made in the private fork of an advisory,
  with commit messages and test names that do not describe the weakness.
  The eight findings are described in `CHANGELOG.md` (section 11.3.0), in
  `docs/hardening-plan.md`, in `PackageReleaseNotes` of
  `Sources/Main/Main.csproj`, in the comments of the changed classes and in
  the names of the tests. These files are in the working tree of a public
  branch and become public with the push, before 11.3.0 is released. The
  low findings are described there too, and they have no fix. This file
  repeats what `CHANGELOG.md` says and adds no detail. It is recorded here
  as it happened.

### The entries of 2027-01-02

These notes give the state when the two rows were added. It changed later
that day: the owner gave the instruction to fix, and the fixes were
written. The newer state is in the next section, "The entries of
2027-01-02, after the fixes".

- **Source.** The security review before the release of 11.3.0
  ([security-reviews.md](security-reviews.md), review 1), part 1: one
  read-only agent of this project read the changes of branch `cra-file` in
  `Sources/Main` and ran probes outside the repository. HEIM-2027-004 is
  its finding 2, and HEIM-2027-005 is its finding 3. The agent graded both
  medium and stated that both are in the released 11.2.0. This is recorded
  as the main session relayed it; the report of the agent was not read for
  this file. The findings were not reported from outside. No exploitation
  is known to this file, and no check for it was made
  ([07-vulnerability-handling.md](../07-vulnerability-handling.md),
  section 3, step 5).
- **Why the rows are due on 2027-01-02.** The rules above ask for one row
  for each finding, on the day it arrives. Both findings are in a version
  that users can install, and the findings of 2027-01-01 with the grade
  medium or high got their rows in the same way. It is not established
  whether either of the two can be exploited in an application.
- **Why two rows.** One row for each finding, as the rules above say. The
  three rows of 2027-01-01 group several findings each; that grouping was
  given by the main session. No grouping was given for these two, and they
  concern different parts of the library.
- **What the rows do not hold.** No description, no severity and no
  affected class: the rule above allows the identifier, the dates and the
  state until the fix is released. The record of the review names each
  finding by its subject only.
- **Where the details are.** The rule above names the private GitHub
  advisory. None exists: `gh api repos/DevOnBike/Security/security-advisories`
  returned an empty list on 2027-01-02. By the main session's statement the
  detailed report is outside the repository, with the main session. That is
  not the place that the rule names; it is recorded here as it is.
- **State on 2027-01-02.** Open. Neither finding is reproduced as a test in
  the repository
  ([07-vulnerability-handling.md](../07-vulnerability-handling.md),
  section 3, step 2). The affected versions before 11.2.0 were not looked
  for. No severity is proposed: a proposal needs the details, which this
  file does not hold. No fix exists, and no go-ahead for a fix was relayed
  to this file. Whether 11.3.0 is released with or without the fixes is the
  owner's decision and is not recorded.
- **Time targets.** The target for the triage decision is 10 working days
  from the report
  ([07-vulnerability-handling.md](../07-vulnerability-handling.md),
  section 3): 2027-01-15, when Saturdays and Sundays are not counted (the
  process does not say which public holidays count). The targets for a
  fixed release count from that decision and depend on the severity, which
  is not rated.
- **The other findings of the same review have no row.** Finding 1, graded
  medium, is in code that exists only on branch `cra-file` and in no
  released version; the process has no rule for such a defect, and a row
  is due on the day a version that holds it is released. Findings 4, 5 and
  6 are graded low and have no row, as the low findings of 2027-01-01 have
  none; whether such findings get a row is not decided.

### The entries of 2027-01-02, after the fixes

Written later on 2027-01-02. The notes above stay as they were written
earlier that day; where a note below differs, the note below is the newer
state. Two notes of this section were overtaken the same day: "State of
the checks" and "Independent review of the fixes" give the state before
the review of the fixes ended. The newer state is in the next section.

- **Decision.** Owner's instruction of 2027-01-02, typed in the main
  session: fix findings 1 to 4 of the review; then wait for the reviewer,
  run the mutations and push. It is recorded as the main session relayed
  it and was not verified. For HEIM-2027-004 and HEIM-2027-005 that
  instruction is the triage decision
  ([07-vulnerability-handling.md](../07-vulnerability-handling.md),
  section 3, step 6). It came on the day of the finding, inside the target
  of 10 working days.
- **What the two findings are.** Both are processor time that a key from
  outside costs before a signature or a key agreement is checked.
  `CHANGELOG.md`, section 11.3.0, "Security", describes them with the
  measurements of the main session, and
  `docs/hardening-plan.md`, section "Findings of the security review before
  11.3.0 (2027-01-02)", gives the cause. This file repeats no number of
  them.
- **HEIM-2027-004** (finding 2): hybrid decryption. Fix, read in the
  working tree for this file:
  `Sources/Main/PostQuantumCryptography/HybridKeyAgreement.cs` reads the
  algorithm identifier of the classical encapsulation before the key is
  decoded, and accepts the identifier of the recipient's key type only;
  everything else is a `CryptographicException`, the exception type of
  before. Test: `Tests/Pqc/HostileKeyAndSignatureTests.cs`
  (`Decrypt_Should_RefuseAClassicalEncapsulationOfAnotherType_BeforeItIsDecoded`).
- **HEIM-2027-005** (finding 3): PDF signature validation. Fix, read in
  the working tree for this file: the new class
  `Sources/Main/PdfSigning/PublicKeyBounds.cs`, with its limits in
  `Sources/Main/PdfSigning/PdfLimits.cs` (`MaxRsaKeyBits`,
  `MaxRsaExponentBits`, `MaxDsaKeyBits`, `MaxDsaSubgroupBits`), is called
  before the signature check in `BouncyCastlePdfSignatureValidator` and in
  `MicrosoftPdfSignatureValidator`, for the key of the signer and for the
  key of the authority of a time stamp. Tests:
  `Tests/PdfSigning/PublicKeyBoundsTests.cs`, and in
  `Tests/PdfSigning/HostileInputTests.cs`
  (`Validate_Should_RefuseTheKeyOfASigner_BeforeACmsLibraryGetsIt`) and
  `Tests/PdfSigning/PdfTimestampTests.cs`
  (`Validate_Should_RefuseTheKeyOfATimestampAuthority_BeforeACmsLibraryGetsIt`).
  `Tests/HostileKeys.cs` writes the keys for these tests.
- **What a caller sees.** Calls that worked can now be refused: a key
  above the limits, or of a type that is not on the list, also with
  `AllowWeakAlgorithms`; and a classical encapsulation under another
  identifier than that of the recipient's key. The list is in
  `CHANGELOG.md`, section 11.3.0, "Read before you update".
- **What stays after the fix**, as `CHANGELOG.md` states it: the largest
  RSA key that passes costs the Bouncy Castle classes about half a second
  for each signature (the main session's measurement of 2027-01-02, not
  repeated for this file).
- **State of the checks, as the main session stated it when this was
  written; not verified.** The solution builds with 0 warnings and 0
  errors. The tests of the PDF area and of the post-quantum area passed on
  Windows with `net11.0`: 946 passed, 0 failed. The full suites on both
  target frameworks and in the Linux container were not run for this
  state. 31 mutation runs of the fixes are running and have no result
  (corrected later still that day: they ended; next section). No
  workflow run exists: the state is not pushed. Nothing ran on macOS. The
  names of the tests above were read in the working tree; they can change
  before the commit.
- **Independent review of the fixes: none is complete.** The hostile-input
  agent of this project (`.claude/agents/hostile-input-reviewer.md`) was
  started for the fixes and returned no result: the safeguards of the
  model stopped the session (the main session's statement). So no
  attacker's pass of the fixes exists. A narrower review by the agent
  `reviewer` (correctness, regressions, the rules of the repository, the
  tests) is in progress and has no result (corrected later still that
  day: it is complete; next section). The rule of `AGENTS.md` for
  code that reads data from outside, an independent read-only review
  before it is called done, and step 5 of
  [07-vulnerability-handling.md](../07-vulnerability-handling.md),
  section 4, are not met for these fixes when this is written.
- **Severity.** Not rated: the owner did not rate the two entries. The
  reviewer's grade is medium, which is not a CVSS rating. No proposal is
  made in the section "Proposed severity"; none was asked for.
- **Time targets.** The targets for a fixed release count from the triage
  decision of 2027-01-02
  ([07-vulnerability-handling.md](../07-vulnerability-handling.md),
  section 3): 2027-02-01 for severity high and 2027-04-02 for severity
  medium. Which one applies is open while the severity is not rated.
- **Not determined.** The first affected version of each entry. Whether
  either finding can be exploited in an application. Whether the entries
  get an advisory or a CVE identifier. No private advisory exists for them
  (query of 2027-01-02, earlier that day).
- **Findings 1 and 4 of the same review are fixed with them and have no
  row.** Finding 1 was in code that no released version has; its fix is
  the call of `PublicKeyBounds` in both time-stamp clients. Finding 4 is
  graded low; its fix is the rule on the CMS content type in
  `Sources/Main/PdfSigning/AbstractPdfSignatureValidator.cs`. Findings 5
  and 6 are open and have no row. One more open point is an entry of
  `docs/hardening-plan.md` since that day, named there by its subject
  only, and has no row.
- **The rule of this file was not kept, a third time.** The rule above and
  [07-vulnerability-handling.md](../07-vulnerability-handling.md),
  sections 4 and 7, keep the description of a finding out of public files
  until the fix is released, and ask for the fix in the private fork of an
  advisory. The owner's rule of 2027-01-02, as the main session relayed
  it, speaks of a finding that is not fixed. Findings 1 to 4 are fixed and
  not released, and they are described in `CHANGELOG.md` (section 11.3.0),
  in `docs/hardening-plan.md`, in `AGENTS.md`, in the comments of the
  changed classes and in the names of the tests. These files become public
  with the push, before 11.3.0 is released, while 11.2.0 on nuget.org
  holds findings 2, 3 and 4. This file points to `CHANGELOG.md` and adds
  no detail. It is recorded here as it happened.

### The entries of 2027-01-02, after the review of the fixes

Written later still on 2027-01-02. Everything that this section says about
the review, the tests and the mutation runs is the main session's
statement and was not verified; the code and the names of the tests were
read in the working tree.

- **The review.** The hostile-input agent did not return a result, so no
  attacker's pass of the fixes exists. The agent `reviewer`
  (`.claude/agents/reviewer.md`) then reviewed a frozen copy of the fixes
  by reading, and ran the build and the tests of the PDF and post-quantum
  areas. It gave nine points: one with the label "critical if confirmed"
  and one with the label high, both suspected and not run by it, three
  medium and four low. Which label belongs to which point was not relayed
  to this file. What was done with each point is in
  [security-reviews.md](security-reviews.md), section 1.12.
- **The code changed after that review.** The corrections for its points
  are in the working tree. No independent party read them.
- **HEIM-2027-006: what it is.** `CHANGELOG.md`, section 11.3.0,
  "Security", entry "PDF validation, content inside the signature",
  describes it, with who could use it. In short: for a signature that is
  meant to be detached and whose CMS structure also carries content, the
  two validators did not digest the same bytes, and each accepted one kind
  of such a signature that the other refused. For the platform validator
  the result was "valid" for a document that the signer did not sign as
  such. This file adds no detail to that entry.
- **Why it has a row.** The rules above ask for one row for each finding,
  on the day it arrives. The finding is in a version that users can
  install, it concerns the verdict "valid", and it has no grade that would
  put it with the low findings, which have no row by a practice that is
  not decided. The main session proposed the row; the owner did not ask
  for it.
- **Why "Not rated".** The reviewer's label for a suspected point is not a
  rating of a confirmed finding, and the mapping of labels to points was
  not relayed. `CHANGELOG.md` says "not graded". A CVSS proposal was not
  asked for and is not made. If the reviewer's label for this point is the
  first one of the list above, the owner's rating decides between targets
  that lie far apart (below).
- **Fix**, read in the working tree: `ContentTypeError` in
  `Sources/Main/PdfSigning/AbstractPdfSignatureValidator.cs` refuses a
  signature whose structure carries content. The rule is in the shared
  validator, so both validators apply it. Test:
  `Validate_Should_RefuseASignatureThatCarriesContentOfItsOwn` in
  `Tests/PdfSigning/HostileInputTests.cs`, with two rows. Read at
  `origin/master`, which is the released 11.2.0: the validators have no
  such rule. That the released platform validator gives "valid" for such
  input is the main session's statement; no test was run against 11.2.0
  for this file.
- **What a caller sees.** A signature that carries content is not valid in
  11.3.0 (`CHANGELOG.md`, section 11.3.0, "Read before you update"). No
  option turns the rule off. Whether a user of 11.2.0 can avoid the
  finding by a setting was not examined.
- **State on 2027-01-02.** Fixed in the working tree; not committed, not
  merged, not released. Not determined: the first affected version, and
  whether the finding can be used against an application (it needs a
  signer who signs a message that another person partly controls). No
  exploitation is known to this file, and no check for it was made
  ([07-vulnerability-handling.md](../07-vulnerability-handling.md),
  section 3, step 5). No private advisory exists.
- **Time targets.** Triage decision: 10 working days from the finding,
  2027-01-15. No decision of the owner is recorded. The targets for a
  fixed release count from that decision and depend on the rating: 7 days
  for critical, 30 for high, 90 for medium.
- **The fixes of HEIM-2027-004 and HEIM-2027-005 changed after the
  review.** For HEIM-2027-005: `PublicKeyBounds` accepts an EC key only
  when it names its curve, and the chain step (`BuildChain`) applies the
  bound to the certificate and leaves out each certificate of the document
  that the bound refuses (tests: `AnEcKey_Should_PassOnlyWhenItNamesItsCurve`
  in `Tests/PdfSigning/PublicKeyBoundsTests.cs`,
  `ACertificateOfTheDocument_WhoseKeyTheBoundRefuses_Should_NotChangeAValidSignature`
  in `Tests/PdfSigning/HostileInputTests.cs`). The cost of an EC key with a
  curve of its own was not measured. For HEIM-2027-004: the first form of
  the check refused a ciphertext for a recipient key under a GOST R 34.10
  identifier, which 11.2.0 read; that form was never released, and an EC
  recipient now reads those identifiers too
  (`Tests/Pqc/HybridGostKeyTests.cs`). Open for HEIM-2027-004, by subject
  only: the parameters of an EC key in the classical encapsulation are not
  checked (`docs/hardening-plan.md`).
- **Checks of the final code.** Build: 0 warnings, 0 errors. Mutation runs
  on Windows with `net11.0`: 39 tried, 38 made a test fail. The one that
  did not: a certificate of the document that the bound refuses goes to
  the chain engine; so no test shows that such a certificate stays out of
  the engine. The tests of the PDF and post-quantum areas passed on
  Windows with `net11.0`. The full suites on both target frameworks and
  in the Linux container were running when this was written and have no
  result here. No workflow run exists: the state is not pushed. Nothing
  ran on macOS.
- **The rule of this file, again.** HEIM-2027-006 is described in
  `CHANGELOG.md`, in `docs/hardening-plan.md`, in a comment of the code
  and in the name of its test, in the working tree, before 11.3.0 is
  released; these files become public with the push. The row above holds
  more than the identifier, the dates and the state, as the other rows of
  2027 do. The rule stands as it is written; the owner decides whether it
  changes.

### HEIM-2027-007 (2027-01-02)

Statements about measurements, reviews and mutation runs are the main
session's and were not verified, except where a note says "read for this
file".

- **What it is.** Processor time and memory that one PDF document can cost
  in validation and signing. `CHANGELOG.md`, section 11.3.0, "Security",
  describes it in the two entries that name HEIM-2027-007. This file adds
  no detail. It was not reported from outside, and no check for
  exploitation was made
  ([07-vulnerability-handling.md](../07-vulnerability-handling.md),
  section 3, step 5).
- **What it does not hold.** The defect of signing a document just below
  2 GB has no entry; it is in `CHANGELOG.md` only.
- **Affected versions.** Measured with the packages of nuget.org in a Linux
  container with 3 GB of memory and .NET 10: with 11.1.0 and with 11.2.0
  one small file ended `Validate` with `OutOfMemoryException`, and another
  one was not finished after 45 seconds. Signing, measured in the same way:
  a file of 61,607 bytes made both versions allocate 475 MiB for one
  signature. Read for this file, in the local package cache: the
  assembly of 11.0.0 has no PDF signing, and those of 11.1.0 and 11.2.0
  have it.
- **Fix.** Part 1, the parser: `PdfReadBudget` (commit `df0be49`). Part 2,
  the signature check and the walk through the form fields:
  `SignedDocument`, `PdfSignatureBudget`, `CmsBounds`, `SignerAlgorithms` and
  `PdfStructure.ReadFields`, all in `Sources/Main/PdfSigning/`.
- **Tests**, read in the working tree, in `Tests/PdfSigning/`:
  `PdfReadBudgetTests.cs` (part 1), `SignatureWorkTests.cs`,
  `CmsBoundsTests.cs`, `FormFieldWalkTests.cs`, `SignedAttributesTests.cs`
  and `SignerAlgorithmsTests.cs` (part 2). Mutation runs of part 2 on
  Windows with `net11.0`: 75 tried, each made a test fail, four of them
  only after a test was added or made exact. For part 1 the message of commit `df0be49` names one check that no
  test pins: the exact width of the margin of the budget.
- **CI, read for this file.** Runs 53341401086 ("Tests", Linux and Windows)
  and 53341401080 ("CRA evidence") ended with success on commit `9e6a895`,
  which holds part 1. No run exists for part 2. The macOS job was skipped.
- **Review.** Part 1 had an independent read-only review. It led to four
  more corrections, which are in the same commit; no independent read of
  them was relayed to this file. Part 2 had one on 2027-01-02, by the agent
  `hostile-input-reviewer` of this project, before the commit. Its points
  on processor time are corrected with part 2. Its first point is about the
  verdict and not about processor time: it is one more way past the policy
  for weak digests, which is the subject of HEIM-2027-002 (`CHANGELOG.md`,
  section 11.3.0, "Security"). The main session ran it against the released
  11.1.0 and 11.2.0: the Bouncy Castle validator of both gives "valid", and
  the platform one does not. No row was added and no rating was changed;
  both are the owner's decisions. The corrections were read by no
  independent party. Neither review has a record in
  [security-reviews.md](security-reviews.md).
- **Workaround for users of 11.2.0.** None is complete. A lower
  `PdfValidationOptions.MaxDocumentLength` does not help against the small
  files. An application can validate in a separate process that has limits
  of its own.
- **Time targets.** The owner gave the order to fix both parts on
  2027-01-02 (`docs/hardening-plan.md`). Counted from that day, a fixed release is due by 2027-02-01 for severity high and by
  2027-04-02 for severity medium.
- **The rule of this file was not kept, again.** The fix was made on the
  public branch and not in the private fork of an advisory, and
  `CHANGELOG.md`, `docs/hardening-plan.md` (part 2 only) and the names of
  the tests describe the findings before 11.3.0 is released. No private advisory
  exists (query of 2027-01-02: an empty list).
- **Correction for HEIM-2027-004 to HEIM-2027-006.** Their rows say "not
  committed when this row was written". Their fixes are in commit
  `673ff9c` of 2027-01-02, on branch `cra-file`; not merged, not released.

## Proposed severity

**Proposal, not approved by the owner.** The owner asked for it on
2026-12-22. The reasoning uses only what this register,
`docs/hardening-plan.md` and `README.md` already say in public; it adds no
detail, and no exploit was written or run for it. The scores were computed
from the vectors below with the Python package `cvss`, version 3.6. The
proposal for HEIM-2026-003 is the main session's, made on 2026-12-22 at the
owner's request; the main session computed the three scores again that day,
and they were computed once more for this file with the same package: 8.7,
6.9 and 6.3.

The proposals for HEIM-2027-001, HEIM-2027-002 and HEIM-2027-003 were made
for this file on 2027-01-01, at the request of the main session. Their
reasoning uses only what `CHANGELOG.md`, section 11.3.0, says in public; no
exploit was written or run for them. The scores were computed on 2027-01-01
with the same package, `cvss` 3.6, installed in a virtual environment outside
the repository; the same installation gave 8.7, 6.9 and 6.3 again for the
three vectors of 2026. The grades "high" and "medium" in the rows are the
reviewers' grades. They are not CVSS ratings, and for HEIM-2027-002 the
proposed score and the grade differ.

The proposal for HEIM-2027-007 is the main session's, made on 2027-01-02 on
the owner's decision of that day. The scores 8.7 and 6.9 were computed with
the same package and computed once more for this file. For this entry, unlike
the others, crafted files were run against the released versions (notes).

A library has no fixed deployment, so each score needs an assumed one. The
environment of a real application can raise or lower it. Each entry groups
several findings; the score is for the one finding named, not for the group.

### HEIM-2026-001

| Item | Value |
| --- | --- |
| Proposed vector | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N` |
| Proposed base score | 8.7 (High) |
| Finding scored | The validator verdict that did not account for all bytes of the document |
| Assumed deployment | A server application that takes PDF documents from untrusted parties, validates them with 11.1.0 with certificate chain validation turned on, and acts on `IsValid` alone |

Reasoning. `docs/hardening-plan.md`, stage 1, says that from 11.2.0 a
signature is invalid when unsigned content follows the last signature. Before
that, content added after a genuine signature did not change the verdict, so
a changed document could pass as signed (VI:H). The attacker needs only a
document that a trusted party signed, and sends the changed file to the
application (AV:N, PR:N).

Assumptions, not derived from the repository:

- AT:N. Holding a genuinely signed document is treated as no special
  condition. With AT:P the score is 8.2.
- UI:N. The server acts on the verdict without a person. If a person must
  open the document, UI:P gives 7.1.
- Chain validation on. With the default options of 11.1.0 the validator
  checked integrity only, so the verdict said nothing about the signer in any
  case; that default is risk P2-3 of `02-risk-assessment.md`, not part of this
  entry.
- An application that also checked `CoversWholeDocument` was not misled. The
  score assumes it did not.

The missing limits on nesting, counts and decompression are the other
candidate for the most severe finding. With default options, and VA:H in
place of VI:H, they give the same score (8.7). Whether a crafted document
stopped the whole process or only one call was not tested for this proposal.

### HEIM-2026-002

| Item | Value |
| --- | --- |
| Proposed vector | `CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N` |
| Proposed base score | 6.9 (Medium) |
| Finding scored | No bound on lengths and work factors read from a stored password record |
| Assumed deployment | A server application that verifies passwords against records in its own database, with default options |

Reasoning. `docs/hardening-plan.md`, stage 2, says that the hashers now cap
the salt and hash lengths on verification and that Argon2id takes its bounds
from the configured parameters instead of 1 GiB. Before that, a record with
large parameters made one verification cost far more memory or time than the
application planned for. The attacker must first be able to write or change
a stored record (PR:H), and then starts verifications by logging in (AV:N).

Assumptions, not derived from the repository:

- PR:H. Write access to the record store is treated as a high privilege. An
  application that lets a user supply a whole record would be PR:L (7.1).
- VA:H. Repeated verifications of such a record are assumed to exhaust the
  memory of the service. If the application limits concurrent verifications,
  VA:L gives 5.1.
- Affected versions are not determined, so the score says nothing about
  which versions it applies to.

The other findings of the group (options not validated, the broad `catch`,
e-mail addresses that could not be parsed back) are rated lower here: as the
two documents describe them, they lose or hide single values. They were not
scored one by one.

### HEIM-2026-003

| Item | Value |
| --- | --- |
| Proposed vector | `CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:L/VA:L/SC:N/SI:N/SA:N` |
| Proposed base score | 6.3 (Medium) |
| Findings scored | The two findings fixed in 11.2.0: K-1 (one message had several valid hybrid ciphertexts) and K-4 (exception types from the ephemeral key of a ciphertext that were not documented) |
| Assumed deployment | A server application that decrypts hybrid ciphertexts from untrusted parties with 11.1.0 or earlier |

Reasoning, as the main session gave it. The attacker sends a ciphertext over
the network, with low complexity (AV:N, AC:L, PR:N, UI:N). An effect needs
an application that relies on one ciphertext for one message (K-1), or one
that handles only `CryptographicException` (K-4); that is the attack
requirement (AT:P). Confidentiality is not affected (VC:N). Integrity is
low (VI:L): a second valid ciphertext exists for the same plaintext, and
the plaintext does not change. Availability is low (VA:L): one request
fails.

The seven deferred findings (K-2, K-3, K-5, K-6, K-7, K-8, K-9) are rated
"Low" by the main session, without a vector or a score: each needs a mistake
of the calling code, or gives only another exception type. They were not
scored one by one.

Not established: whether any of the nine behaviours is a vulnerability
(see the note on HEIM-2026-003 above). The score is a proposal for the case
that the owner treats K-1 and K-4 as one.

### HEIM-2027-001

| Item | Value |
| --- | --- |
| Proposed vector | `CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N` |
| Proposed base score | 8.3 (High) |
| Finding scored | H1: `MlKemEnvelopedCms.Decrypt` did not use the key of the given certificate only |
| Assumed deployment | A server application built for `net11.0` that takes CMS envelopes from untrusted parties and decrypts them with `MlKemEnvelopedCms` of 11.2.0, under an account whose certificate store holds another certificate with a private key |

Reasoning. `CHANGELOG.md`, section 11.3.0, says that before the fix the
platform also searched the certificate stores of the user and of the machine
and decrypted for any recipient whose key it found, so a sender could have a
private key of the host used, other than the key the caller gave, by naming
that certificate as the recipient. The sender needs only to send an envelope
(AV:N, AC:L, PR:N, UI:N).

Assumptions, not derived from the repository:

- AT:P. A second certificate with a private key, in a store that the process
  can read, is treated as a condition of the deployment. With AT:N the score
  is 8.8.
- VC:H. It is assumed that the use of a private key that the application did
  not select, on an envelope that the sender made, can expose data that this
  key protects. What a sender gains was not examined and not tested for this
  proposal; it depends on what the application does with the result of the
  call. With VC:L the score is 6.3.
- VI:L. The application receives content that was not encrypted for the key
  it selected. The class is documented as not authenticated (risk P16-1 of
  `02-risk-assessment.md`), so a caller could not rely on the origin of the
  content before the fix either.
- Which platforms show the behaviour was not determined for this file. The
  main session observed it in a Linux container (OpenSSL 3.5.10); the
  reviewers ran on Windows.

The class is marked experimental and exists only in the `net11.0` build.
That limits who is affected; the base score does not show it.

### HEIM-2027-002

| Item | Value |
| --- | --- |
| Proposed vector | `CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N` |
| Proposed base score | 8.2 (High) |
| Finding scored | M4: a time stamp with an earlier time, made with the key of an expired authority, made an expired signer certificate valid |
| Assumed deployment | A server application that takes PDF documents from untrusted parties, validates them with 11.2.0 with default options (certificate chain checked) and acts on `IsValid` alone |

Reasoning. `CHANGELOG.md`, section 11.3.0, says that the validator checked
the certificate of the time-stamp authority at the time that the authority's
own token states, so a token with an earlier time, made with the key of an
expired authority, made an expired signer certificate valid. A document
signed under an expired certificate then passed as validly signed (VI:H).
The attacker sends the document to the application (AV:N, PR:N, UI:N).

Assumptions, not derived from the repository:

- AC:H. The attacker must hold the private key of an expired signer
  certificate and the private key of an expired certificate of a time-stamp
  authority that chains to an anchor the validator trusts. How hard these
  keys are to get is outside the repository. With AT:P in place of AT:N, or
  with AC:L and AT:P, the score is the same (8.2).
- UI:N. The server acts on the verdict without a person. If a person must
  open the document, UI:P gives 6.0.
- The reviewers graded M4 medium. The base score is High because the base
  metrics have one step (AC:H) for the two keys, however hard they are to
  get. The owner decides which of the two the register keeps.

The other findings of the group, under assumptions of the same kind:

- M3 (the policy against weak digests could be passed): the same vector and
  score, 8.2, if a forged signature under a refused digest is assumed
  possible. A forgery needs a break of that digest; that is the AC:H.
- M5 (an authority that did not finish its answer blocked the call):
  `AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:L`, 6.3. The attacker is the
  time-stamp authority or sits between it and the signer (AT:P), and one
  signing call is blocked (VA:L). If blocked calls are assumed to stop the
  service, VA:H gives 8.2. That was not tested.
- M6 (the Bouncy Castle client accepted a token whose signature did not
  verify): `AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:L/VA:N`, 6.3, for the same
  position of the attacker. The signed document then holds a token that is
  not genuine (VI:L).

### HEIM-2027-003

| Item | Value |
| --- | --- |
| Proposed vector | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N` |
| Proposed base score | 6.9 (Medium) |
| Finding scored | M2: FF1 had no useful upper length |
| Assumed deployment | A server application that passes text from untrusted parties to `CreditCardFpe` of 11.2.0 without a length limit of its own |

Reasoning. `CHANGELOG.md`, section 11.3.0, says that FF1 had no useful upper
length and that 4000 digits took several seconds of one processor. A party
that can send text to the application makes one call cost that much (AV:N,
AC:L, PR:N, UI:N, VA:L).

Assumptions, not derived from the repository:

- AT:N. The application sets no length limit before the call. An application
  that does (a card number has at most 19 digits) is not affected.
- VA:L. One call keeps one processor busy for seconds. Whether repeated
  calls stop the service was not tested; with VA:H the score is 8.7.
- `EmailFpe` had a bound of 1024 characters before the fix, so its cost for
  one call was bounded (the comment in
  `Sources/Main/FormatPreservingEncryption/EmailFpe.cs` gives a third of a
  second).

M2 is scored because it gives the highest score of the three under the
assumptions stated. M7 has the graver effect and depends more on its
assumptions:

- M7 (the random source of the Bouncy Castle based classes read the
  operating system one time only, so two copies of one process state
  produced the same keys):
  `CVSS:4.0/AV:N/AC:H/AT:P/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N`, 6.0
  (Medium). Assumed deployment: processes that are started from one snapshot
  of a running process (a virtual machine or a container) and use the Bouncy
  Castle based classes (AT:P); the attacker holds one of the copies or its
  output, which is treated as a low privilege (PR:L, AC:H), and learns keys
  of another copy (VC:H). If holding a copy is treated as no privilege, PR:N
  gives 8.2. No snapshot of a virtual machine or of a container was made for
  this proposal; the evidence is the unit test
  `Tests/Randomization/RecommendedSecureRandomTests.cs`.
- M1 (the streaming AES-GCM classes accepted an empty or short key): not
  scored. The key is given by the calling code, and no input of an attacker
  is part of the finding. The effect of such a mistake is high: the stream
  is only as strong as the key.

### HEIM-2027-007

| Item | Value |
| --- | --- |
| Proposed vector | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N` |
| Proposed base score | 8.7 (High) |
| Finding scored | One small document that exhausts the memory of the process |
| Assumed deployment | A server application that validates PDF documents from untrusted parties with 11.2.0 |

Reasoning, as the main session gave it. The attacker sends one document to
the application (AV:N, AC:L, AT:N, PR:N, UI:N). The memory of the process is
shared, so one document can stop the work of all users of the process
(VA:H). No document is read or changed by it (VC:N, VI:N).

Assumptions, not derived from the repository:

- VA:H. The measurement showed that the call ends with
  `OutOfMemoryException`; whether other work of the same process fails with
  it was not relayed to this file. An application that validates in a
  separate process with limits is nearer to VA:L, which gives 6.9 (Medium).
- UI:N. The server validates without a person.

The findings of the group that cost processor time only, and signing, were
not scored one by one.
