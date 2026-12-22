# Gap list

Task T9 of [CRA-TASK.md](CRA-TASK.md). One item for each row of
[03-annex-I-mapping.md](03-annex-I-mapping.md) that has the status "partly
met" or "not met", and a second group of items for gaps that are not a row of
Annex I of Regulation (EU) 2024/2847.

How to read this file:

- It is a voluntary record. The owner decided on 2026-12-22 that the publisher
  is not treated as the manufacturer today
  ([01-scope-and-role.md](01-scope-and-role.md), sections 4.9 and 7). An item
  says how far the product and its process are from a requirement; it does
  not say that a duty applies today.
- No item, and no sum of items, is a statement that the product meets the
  regulation. Closing every item here would not be such a statement either:
  that judgement is not made in this folder.
- The state described is the source at commit `7b4204e` on branch `cra-file`
  (package version 11.2.0, not released), and the versions on nuget.org where
  an item says so. For the commits after `0153e95` the tests were run
  locally on Windows; CI on commit `7b4204e` ended with success on Linux and
  on Windows (run 51164738911), and for the commits between see the checks
  of pull request #9.
- This file fixes nothing. Each proposed fix is a proposal. Effort and
  priority are estimates made for this file; the owner has not confirmed
  them.
- The detail of each gap, with its evidence, is in the file that the item
  names. Each of those files states in plain words what is not known, not
  decided or not checked; this file says who acts.
- Risk identifiers such as P2-3 and finding identifiers such as K-1 refer to
  [02-risk-assessment.md](02-risk-assessment.md), sections 6 and 6.24.

## Scales

Effort, for the party that acts:

| Effort | Meaning |
| --- | --- |
| S | One working day or less. |
| M | More than one day, up to about two weeks. |
| L | More than two weeks, or the work depends on a party outside the project. |

Priority. The first line that fits gives the priority:

| Priority | Meaning |
| --- | --- |
| 1 | The gap leaves a known weakness in a released version; or it concerns a residual risk rated High in [02-risk-assessment.md](02-risk-assessment.md); or it must be closed before or at the release of 11.2.0, by a rule of this folder or a decision of the owner. |
| 2 | The gap must be closed before the publisher takes the manufacturer role (for example before a declaration can be drawn up); or it concerns a residual risk rated Medium. |
| 3 | Neither. The gap concerns a residual risk rated Low, or it is an improvement. |

An item with several sub-points has the priority of its most urgent
sub-point.

Who acts:

| Who acts | Meaning |
| --- | --- |
| Owner | A decision, a statement, a repository setting or an account action. Only the owner can do it. |
| Product work | A change to the product code or its tests. It needs the owner's go-ahead first. |
| Pipeline | Done by the release workflow at the first release, which the owner starts. |

## 1. Items for the rows of Annex I

### G-I-1: Part I, (1) Security appropriate to the risks (partly met)

Why it matters: the other rows of Part I rest on the risk assessment. While
its ratings are not confirmed, the treatment of each risk is a proposal of
this folder and not a decision of the publisher.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | The ratings are not confirmed by the owner | Read [02-risk-assessment.md](02-risk-assessment.md); confirm or change each rating and the three proposed changes (P2-3, P12-3, P15-1) | S | Owner |
| b | One residual risk is High (C-1): the released versions predate the hardening | Release 11.2.0 (item G-I-2a) | S | Owner, pipeline |
| c | Of the nine findings of the key and signature tests, two are fixed, tested and reviewed, and seven are deferred; none is rated in the assessment | Item G-K | See G-K | Product work, owner |
| d | No independent review of the assessment and no cryptographic review of the constructions; none by an outside party is planned (owner's decision of 2026-12-22) | Keep the decision on record as it is, or order a review of the hybrid constructions (P15-2) and the PDF validator | L | Owner |

Priority: 1 (a residual risk rated High).

### G-I-2a: Part I, (2)(a) No known exploitable vulnerabilities at release (not met)

Why it matters: the versions that users can install today contain the known
weaknesses of HEIM-2026-001 and HEIM-2026-002
([registers/vulnerabilities.md](registers/vulnerabilities.md)). This is the
only row with the status "not met".

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | No released version has the fixes; 11.2.0 has no release date | Merge the branch and release 11.2.0 from the default branch; check the release against [evidence/README.md](evidence/README.md), section 6 | S | Owner, pipeline |
| b | The 10.x versions stay on nuget.org with the weaknesses of HEIM-2026-002 and are not marked as deprecated | Mark them as deprecated on nuget.org at the release of 11.2.0 (owner's decision of 2026-12-22) | S | Owner |
| c | The severity of the entries is a proposal that the owner has not approved; the affected versions of HEIM-2026-002 are not determined | Approve or change the severity; compare the hashers and `EmailFpe` of the released versions with the fix to find the affected versions | S | Owner |
| d | HEIM-2026-003: K-1 and K-4 are fixed on this branch, not in a release; seven findings are deferred and stay in 11.2.0; the severity is a proposal, the first affected version is not determined, and no decision says whether the fixed findings get an advisory | Item G-K, sub-points a and b | S | Owner |
| e | 4 code scanning alerts are open until after the merge (15 of 19 were dismissed on 2026-12-22) | Item G-A | S | Owner |

Priority: 1 (a known weakness in a released version).

### G-I-2b: Part I, (2)(b) Secure by default configuration (partly met)

Why it matters: an integrator who keeps the defaults should get the safer
behaviour. In the released versions the PDF validator checks integrity only
by default (P2-3).

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | The change of the validation default (commit `49fa812`) is not released | Release 11.2.0 (item G-I-2a) | S | Owner, pipeline |
| b | Revocation is not checked by default (P2-4) | Decide: keep it off and keep the condition in the user information, or add long-term validation (queued in `docs/hardening-plan.md`) | L | Owner, then product work |
| c | With an empty `TrustedCertificates` the trust store of the operating system is the anchor (P2-3) | Keep as a documented condition of use, or decide to require explicit anchors in a later major version | S to decide | Owner |
| d | The default document limit of 256 MiB is large for a server that takes uploads (P2-1) | Keep the condition in the user information; decide on a lower default | S | Owner, then product work |
| e | The PBKDF2 lower bound on verification is 1 000 iterations (P6-2) | Decide whether to raise the bound; old records then need a migration path | M | Owner, then product work |
| f | Two .NET classes accept a key of another parameter set (finding K-2, deferred by the owner) | Item G-K, sub-point e | S | Product work |

Priority: 1 for sub-point a (released versions); 2 for the others (residual
risks rated Medium).

### G-I-2c: Part I, (2)(c) Vulnerabilities can be addressed by security updates (partly met)

Why it matters: a fix reaches users only as a new package version, and the
workflow that makes one has not made a release.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | No release has been made with `.github/workflows/publish-nuget.yml` | Release 11.2.0 and check it (item G-I-2a) | S | Owner, pipeline |
| b | Users of 10.x and 0.0.x must move to 11.2.0 or later; how much the public API changed between 10.x and 11.x was not checked | Compare the public API of 10.0.2 and 11.2.0 and state the result in `SECURITY.md` and [09-support-period.md](09-support-period.md) | M | Owner, or this folder on the owner's request |

Priority: 1 (must be closed at the release of 11.2.0; residual risk C-1).

### G-I-2e: Part I, (2)(e) Confidentiality of data (partly met)

Why it matters: the library exists to protect data. The open points limit
what an integrator can rely on without extra measures of its own.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | No associated data in the AEAD interfaces (P8-3) | The queued work "associated data and versioned format" of `docs/hardening-plan.md` (12.0) | L | Product work |
| b | `MlKemEnvelopedCms` is not authenticated (P16-1); stated on the class | Keep the documented condition, or offer an authenticated envelope | L | Owner, then product work |
| c | The hybrid key derivation is bound to both encapsulations since commit `886797c` (finding K-1), but the public keys of the recipient are not bound (P15-2), and earlier ciphertexts are still read by default | Item G-K, sub-points c, d and l; the queued work "X-Wing and context strings" of `docs/hardening-plan.md` | L | Product work |
| d | The key classes keep the caller's array and wipe it on dispose (finding K-8, deferred by the owner) | Item G-K, sub-point g | S | Product work |
| e | No known-answer vectors for ML-KEM, ML-DSA, SLH-DSA, Argon2id and HPKE (P11-1) | Pin NIST ACVP, RFC 9106 and RFC 9180 vectors in the tests | M | Product work |
| f | Copies of keys outside the library's buffers (B4-1) | None proposed: accepted by the owner on 2026-12-22 as a limit of a managed runtime | None | None |

Priority: 2 (residual risks rated Medium).

### G-I-2f: Part I, (2)(f) Integrity of data, commands, programs and configuration (partly met)

Why it matters: signature verification and PDF validation give a verdict
that an application acts on; the package itself must be traceable to its
source.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | Changes made by a later signed revision of a PDF are not evaluated (P2-2) | The queued work on DocMDP and FieldMDP of `docs/hardening-plan.md`; until then the condition in the user information | L | Product work |
| b | Who counts as a trusted signer depends on the anchors, and a caller can turn the chain check off (P2-3) | Keep as a documented condition of use | None | None |
| c | Open findings in signature verification: K-2, K-3, K-9 (deferred by the owner) | Item G-K, sub-points e and h | S | Product work |
| d | The `publish` and `release` jobs have not run | Release 11.2.0 and check it (item G-I-2a) | S | Owner, pipeline |
| e | The package has no author signature | Decide whether to sign packages; it needs a code signing certificate | L | Owner |

Priority: 1 for sub-point d (at the release of 11.2.0); 2 for the others.

### G-I-2h: Part I, (2)(h) Availability; resilience against denial of service (partly met)

Why it matters: the library parses documents, keys and ciphertexts that come
from outside. Input that exhausts memory, or an exception type that the
application does not expect, can stop a service.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | Validation holds the whole document in memory; the default limit is 256 MiB (P2-1) | Streaming validation (queued in `docs/hardening-plan.md`); until then the condition in the user information | L | Product work |
| b | Exception types for bad keys and ciphertexts are not unified; `InvalidCastException` and `NullReferenceException` can reach the caller (findings K-5 to K-7, deferred by the owner). Two points of the review of the hybrid fix are deferred: double work for a forged envelope in the default mode (R-4) and a costly refusal of explicit curve parameters (R-5) | Item G-K, sub-points e, f, j and k | M | Product work |
| c | The two chain tests of `Tests/PdfSigning/HostileInputTests.cs` pass on Linux in CI, but the review and the mutation of chain building were made on Windows and `net10.0` only; macOS is not tested at all (P2-5) | Repeat the review and the mutation on Linux; on macOS when a runner is available | M | Product work |
| d | No fuzz harness | The queued fuzz harness for the PDF parser of `docs/hardening-plan.md` | M | Product work |

Priority: 2 (P2-1 is rated Medium).

### G-I-2i: Part I, (2)(i) No negative impact on the availability of other services (partly met)

Why it matters: since commit `49fa812` chain building runs with the default
options, on certificates taken from the document. Two settings keep it off
the network. Since commit `97dc89d` a test in the repository observes that
they do (`Tests/PdfSigning/NoNetworkAccessTests.cs`; passed on Linux and on
Windows in run 51164738911 on commit `7b4204e`), so the gap that lowered
this row from "met" is closed. The row stays "partly met" for what that test
does not show.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | The test does not cover the chain of a time-stamp token; it goes through the same `BuildChain` with the same options | Add a case with a time-stamp token whose certificate names the listener | S | Product work |
| b | macOS is not tested (its job is switched off), and what its chain engine downloads was never verified | Run the test on macOS when a runner is available, or state macOS as not tested in the user information | S | Owner |

Priority: 3 (B2-1 is rated Low with the defaults). The status can return to
"met" when sub-point a is closed and sub-point b is decided.

### G-I-2j: Part I, (2)(j) Limited attack surface (partly met)

Why it matters: the PDF parser is hand-written and reads hostile input.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | The PDF parser has no fuzz harness | The queued fuzz harness of `docs/hardening-plan.md` | M | Product work |
| b | The time-stamp client accepts plain `http` (P4-3) | None proposed: accepted by the owner on 2026-12-22 and documented | None | None |

Priority: 3 (the residual risks P1-1 to P1-3 and P4-3 are rated Low).

### G-I-2k: Part I, (2)(k) Reduced impact of an incident (partly met)

Why it matters: when one key is used in several contexts, the library gives
no help to keep a ciphertext of one context from being accepted in another.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | No associated data and no versioned format (P8-3) | The same queued work as G-I-2e, sub-point a | L | Product work |
| b | A managed library cannot isolate itself from the application | None proposed: a property of this kind of product | None | None |

Priority: 2 (P8-3 is rated Medium).

### G-II-1: Part II, (1) Identify and document vulnerabilities and components; SBOM (partly met)

Why it matters: a user or an authority can ask which components a released
version contains. Today an SBOM exists only as a workflow artefact that
expires after 90 days.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | No SBOM for a released version | The release workflow attaches it to the GitHub release | S | Pipeline |
| b | The SBOM does not list the .NET runtime or the build tools | State the limit with each release (it is in [evidence/README.md](evidence/README.md)), or extend the SBOM | M | Owner, then this folder |
| c | Severity of the three entries only proposed; affected versions of HEIM-2026-002 not determined; HEIM-2026-003 without a first affected version or a decision on an advisory | Items G-I-2a, sub-point c, and G-K, sub-point b | S | Owner |
| d | 4 code scanning alerts are open until after the merge (15 of 19 were dismissed on 2026-12-22) | Item G-A | S | Owner |

Priority: 1 (sub-point a is due at the release of 11.2.0).

### G-II-2: Part II, (2) Remediate without delay; security updates apart from feature updates (partly met)

Why it matters: the two findings of 2026-12-20 have fixes that users cannot
install.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | The fixes are not released | Release 11.2.0 (item G-I-2a) | S | Owner, pipeline |
| b | The time targets of [07-vulnerability-handling.md](07-vulnerability-handling.md), section 3, have never been measured | Record the dates of the two entries against the targets when 11.2.0 is released | S | This folder, after the release |
| c | 11.2.0 mixes security fixes with other changes | For later fixes, release a patch version that holds the fix only | S for each release | Owner |
| d | No fix for the 10.x line | None proposed: the line is not supported (owner's decision of 2026-12-22); see G-I-2a, sub-point b | None | None |

Priority: 1 (a known weakness in a released version).

### G-II-3: Part II, (3) Effective and regular tests and reviews (partly met)

Why it matters: a review before each release is defined, but no record shows
that one was made.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | No record of a security review before a release; the first is due with 11.2.0, and the place of the records is not decided | Decide where the records live; write the first record before the release ([07-vulnerability-handling.md](07-vulnerability-handling.md), section 11) | S | Owner |
| b | The macOS job is switched off | Switch it on again when the hosted runners pick the job up, or state macOS as not tested in the user information | S | Owner |
| c | No fuzz harness and no vectors from NIST ACVP | Items G-I-2j, sub-point a, and G-I-2e, sub-point e | M | Product work |
| d | The coverage figures are from a run before the last product commits | Read them again from a run on the release commit | S | This folder |
| e | No review by a party outside the project, and none is planned | See G-I-1, sub-point d | L | Owner |
| f | 4 code scanning alerts are open until after the merge; seven findings and three points of the review of the hybrid fix are deferred | Items G-A and G-K | S | Owner, product work |
| g | The pipeline does not validate signed sample documents with independent tools, although the owner decided that it should ([evidence/README.md](evidence/README.md), section 6) | Add the step to the evidence workflow | M | This folder, with the owner's go-ahead |

Priority: 1 (sub-point a is due before the release of 11.2.0).

### G-II-4: Part II, (4) Public disclosure of fixed vulnerabilities (partly met)

Why it matters: users of 11.1.0 and earlier have no public notice that tells
them to update.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | No advisory is published, because no fixed version is released | Publish the two advisories after 11.2.0 is on nuget.org (owner's decision of 2026-12-22); drafts can be prepared before | S | Owner |
| b | The findings were described on public branches before a fix was available | Cannot be undone. For later findings keep the rule of the register | None | None |

Priority: 1 (follows the release of 11.2.0).

### G-II-5: Part II, (5) Coordinated vulnerability disclosure policy in place and enforced (partly met)

Why it matters: a reporter looks for the policy on the default branch and in
the "Security" tab of the repository, and finds none there today.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | `SECURITY.md` is on this branch only | Merge to the default branch | S | Owner |
| b | No report has been handled under the policy | None proposed: shown by the first report. A rehearsal with a made-up report is possible | S | Owner |
| c | The wording was not reviewed by a lawyer | Ask for that review with the legal advice on the role (item G-R) | L | Owner |

Priority: 1 (sub-point a is part of the merge before the release).

### G-II-6: Part II, (6) Sharing of information on vulnerabilities; contact address (partly met)

Why it matters: the two contacts are useful only when a reporter can find
them and a person reads them.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | The files that name the contacts are on this branch only | Merge to the default branch | S | Owner |
| b | No report has arrived through either contact; the mailbox was not tested | Send a test message to the address and a test report through the form, and record the result in [07-vulnerability-handling.md](07-vulnerability-handling.md) | S | Owner |

Priority: 1 (sub-point a is part of the merge before the release).

### G-II-7: Part II, (7) Secure distribution of updates (partly met)

Why it matters: provenance and checksums are proven in a dry run only.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | No real release has been made with the workflow | Release 11.2.0; then do the check of the package from nuget.org that [evidence/README.md](evidence/README.md), section 6, asks for | S | Owner, pipeline |
| b | The package has no author signature | See G-I-2f, sub-point e | L | Owner |

Priority: 1 (at the release of 11.2.0).

### G-II-8: Part II, (8) Updates without delay, free of charge, with advisory messages (partly met)

Why it matters: the same as G-II-2 and G-II-4, seen from the user.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | No advisory message exists | Item G-II-4, sub-point a | S | Owner |
| b | The fixes of HEIM-2026-001 and HEIM-2026-002 are not released | Release 11.2.0 (item G-I-2a) | S | Owner, pipeline |
| c | The 10.x line gets no update | None proposed: not supported; the deprecation notice of G-I-2a, sub-point b, tells its users | None | None |

Priority: 1 (a known weakness in a released version).

## 2. Gaps that are not a row of Annex I

### G-K: The findings of the key and signature tests

Source: [02-risk-assessment.md](02-risk-assessment.md), section 6.24, and
`Tests/Pqc/HostileKeyAndSignatureTests.cs`. Register entry HEIM-2026-003.
The work that is deferred is listed in `docs/hardening-plan.md`, section
"Deferred findings of the key and signature tests (2026-12-22)".

Why it matters: the tests recorded nine behaviours that an integrator would
not expect. Owner's decision of 2026-12-22 (third message, relayed by the
main session, not verified): fix everything from medium upward now, in this
pull request; the minor findings wait. Two findings, K-1 and K-4, are fixed
and tested (commits `886797c` and `d00ce82`), and an independent review of
the fix by a reviewer agent of this project is done. Seven findings are
deferred, and the review left three more deferred points. It is not
established whether one of the nine can be exploited in an application.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | The tests of the fix of K-1 and K-4 ran on Windows (locally) and on Linux and Windows in CI (run 51164738911 on commit `7b4204e`: 1011 tests on `net10.0`, 1035 on `net11.0`, 0 failed), but that commit is not the release commit, the reviewer ran nothing on Linux or macOS, and nothing ran on macOS | Read the run of the workflow "Tests" for the commit that is released and record it; macOS when a runner is available | S | Owner, this folder |
| b | HEIM-2026-003: the severity is a proposal of the main session (CVSS 4.0 base score 6.3 for K-1 and K-4; "Low" for the seven deferred findings) that the owner has not approved; the affected versions are "up to 11.1.0" without a first version; no decision says whether the fixed findings get an advisory with 11.2.0 | Approve or change the proposal; decide on the advisory; K-1 is in released versions | S | Owner |
| c | Ciphertexts of versions before 11.2.0 are still read by default and keep the property of K-1 | Tell users to pass `acceptLegacyKeyDerivation: false` when no earlier ciphertext is left ([05-user-information.md](05-user-information.md), item 5, point 18); decide when the default changes | S | Owner |
| d | The public keys of the recipient are not bound into the hybrid key derivation (P15-2) | Deferred by the owner to 12.0, with a versioned format | L | Product work |
| e | K-2 (another parameter set accepted), K-3 (null data verifies as the empty message), K-5 (`InvalidCastException` for a key of another algorithm), K-6 (`NullReferenceException` for null arguments): deferred | The entries of `docs/hardening-plan.md`; recommended there for the next version after 11.2.0 | S each; M for K-6 | Product work |
| f | K-7 (no single exception type for a bad ciphertext): deferred | A short plan first, because the change alters what callers can catch | M | Product work |
| g | K-8 (the key classes validate nothing and keep the caller's array): deferred | Document the ownership; consider a copy in 12.0 | S, then M | Product work |
| h | K-9 (a BER-encoded key is accepted by one implementation): deferred | Recommended: accept and document | S | Owner, then this folder |
| i | Limits of the tests: the .NET SLH-DSA class was tested only on a platform without SLH-DSA support; HPKE (P11) and `MlKemEnvelopedCms` (P16) are not covered | Extend the tests when a platform with SLH-DSA support is in CI | M | Product work |
| j | Review finding R-4, envelope part: in the default mode a forged or earlier envelope makes `PqcEnvelopedCryptoService` run the key agreement and the decapsulation twice. Deferred | Recover the secrets once; until then strict mode avoids it | S | Product work |
| k | Review finding R-5: an EC ephemeral key with explicit curve parameters costs 30 to 70 ms before it is refused (the reviewer's measurement). Deferred | Refuse parameters that are not the named curve of the recipient, after a compatibility check for earlier ciphertexts | M | Product work |
| l | A subclass of `PqcEnvelopedCryptoService` written before 11.2.0 can stop reading what the base class writes until it follows the new contract (review findings R-1 and R-2), and a key derivation function of the caller that ignores its context removes the binding | Not solvable in code. The contract for subclasses is stated in the class comment, in `README.md` and in [05-user-information.md](05-user-information.md), item 5, point 18. The condition on the key derivation function is in that file only: add it to the comment of the constructor of `PqcEnvelopedCryptoService` | S | Product work |

Every deferred sub-point (d to h, j and k) is not started and needs the
owner's go-ahead: ten deferred points in all (seven findings, the
recipient's public keys, R-4 and R-5). The fixes proposed for them are
recommendations of the main session, not decisions of the owner. The same
section of `docs/hardening-plan.md` also lists six points found while the
documentation comments were written (one is done in commit `b6443eb`, five
are open); they are not part of this item.

Priority: 1 for sub-points a and b (a fix that ships in 11.2.0 is checked on
the release commit, and the review before a release covers the register); 2
for sub-points c and d (P15-2 is rated Medium); 3 for the deferred findings
of sub-points e to k (graded minor by the owner, or low by the reviewer).

### G-A: The open code scanning alerts

Source: [00-inventory.md](00-inventory.md), section 6.3; risk C-2.

Why it matters: open alerts hide a new alert, and three of them point at a
real setting of `.github/workflows/build.yml` on `master`. Of the 19 alerts
read on 2026-12-22, 15 were dismissed that day with a reason each, and 4 are
open.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | Done on 2026-12-22: 15 DevSkim alerts dismissed with a reason each (12 DS172412, 2 DS173237, 1 DS440100; read back with `gh api`), and the line of `cleanup.ps1` removed on this branch (commit `03e6006`). Open: 4 alerts. The three CodeQL alerts are expected to close after the merge (not verified); the alert of `cleanup.ps1` does not close by itself, because DevSkim no longer runs | After the merge check the CodeQL alerts and dismiss the alert of `cleanup.ps1` as fixed | S | Owner |

Priority: 1 (what is left is small, but the review of the open alerts is a
part of the review before a release; [07-vulnerability-handling.md](07-vulnerability-handling.md),
section 11).

### G-S: Repository settings

Source: [02-risk-assessment.md](02-risk-assessment.md), row B8-1 and section
8, row 12; [00-inventory.md](00-inventory.md), section 2.3.

Why it matters: the default branch is the only branch that can release.
Until 2026-12-22 nothing protected it and the default workflow token
permission was `write`. Both were set that day on the owner's instruction
and read for this file with `gh api` after the change. What is left is what
the settings do not do.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | Done on 2026-12-22: `master` is protected. A pull request is required (0 approving reviews), the status checks `linux` and `windows` are required, the rule applies to administrators, force pushes and deletion are off. No ruleset exists | None | None | None |
| b | Done on 2026-12-22: the default workflow token permission is `read`, and workflows may not approve pull requests | None | None | None |
| c | Two-factor authentication is the owner's statement and was not verified | None for this folder: it cannot read the setting | None | None |
| d | No lock file or package source mapping for the build (B6-2) | Add `packages.lock.json` or package source mapping | M | Product work |
| e | No second person reviews a change: 0 approving reviews, because there is one maintainer. An administrator can change or remove the protection, and the maintainer is the administrator | None proposed while there is one maintainer. Decide whether to accept it as the residual risk of B8-1 | S | Owner |
| f | The `evidence` job is not a required check (its `pull_request` trigger has a `paths` filter, so a required check would block every pull request outside those paths); the CodeQL checks are not required; the `mac` job is off | Let the evidence workflow report on every pull request (a job that ends at once outside the paths), then require it; decide on the CodeQL checks | S | Pipeline, owner |
| g | Tags and releases are not covered by branch protection | Add a tag ruleset for the release tags `v*`, or record that the release job creates the tag and runs only from the default branch | S | Owner |

Priority: 2 for sub-points d and e (B6-2 and B8-1 are rated Medium); 3 for
f and g. Sub-points a and b had priority 1 and are done.

### G-VII: Annex VII, technical documentation

Source: [04-technical-documentation.md](04-technical-documentation.md),
section 2 (one item "Missing", nine "Present, in part") and section 3.

Why it matters: the technical documentation is what a manufacturer shows on
request. The items below are not needed while the publisher is not treated
as the manufacturer.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | Items 1(b), 6 and 8: no component list, test report or SBOM is kept with a released version | The release workflow attaches them to the GitHub release | S | Pipeline |
| b | Item 1(d): the gaps of the user information | Item G-AII | See G-AII | Owner |
| c | Item 2(a): no single architecture description and no diagram | Write one document from the files that item 2(a) names | M | This folder, on the owner's request |
| d | Item 2(b): `SECURITY.md` not on the default branch; process never used; no notification end-point | Items G-II-5 and G-14 | See those | Owner |
| e | Item 2(c): release jobs never ran; no monitoring of the released package beyond the dependency scan and Dependabot; builds are not checked for reproducibility | Release 11.2.0; decide whether more monitoring is needed | S | Owner |
| f | Item 4: the support of .NET 10 and .NET 11 by Microsoft ends on November 14, 2028 (read on 2026-12-22), about three years before the declared end of the 11.x line (December 2031), and what support means after that date is not decided; the Bouncy Castle project states no support period; the expected time of use and the fit with Art. 13(8) and 13(10) are not answered | Decide how the 11.x line is supported after November 2028 (for example a later line that targets a supported runtime), and answer the open questions of [09-support-period.md](09-support-period.md), section 4 | M | Owner |
| g | Item 5: no published reference of a harmonised standard, and no published simplified format of Art. 33(5), was found on the Commission's pages on 2026-12-22; the Official Journal itself was not searched | Search the Official Journal before the manufacturer role starts | S | Owner |
| h | Item 6: no test by a party outside the project; no test report for the vulnerability handling process | See G-I-1, sub-point d, and G-II-5, sub-point b | L | Owner |
| i | Item 7 (missing): no declaration | Item G-AV | See G-AV | Owner |
| j | Keeping: the mirror on a second hosting provider is not set up; nothing says what happens to the material if the business stops | Set up the mirror; record the provider, the account and how it is updated; decide the second point | S | Owner |

Priority: 1 for sub-point a (at the release of 11.2.0); 2 for the others
(before the manufacturer role).

### G-AII: Annex II, information and instructions to the user

Source: [05-user-information.md](05-user-information.md), "Gaps of this
file".

Why it matters: the user information carries the conditions of secure use
that the library cannot enforce.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | Item 1: the address is a city only | Give the full postal address | S | Owner |
| b | Item 5: the changes behind points 2 and 6 and the new documentation comments are not released | Release 11.2.0 | S | Owner, pipeline |
| c | Item 5: the conditions do not cover the seven deferred findings; the owner has not decided which of them becomes a condition of use | When a deferred finding is documented and not fixed (recommended for K-8 and K-9), add it as a condition | S | This folder, after the owner's decision |
| d | Item 6: no declaration exists | Item G-AV | See G-AV | Owner |
| e | Item 7: the version that users of 10.x are sent to has no release date; since commit `433026d` `SECURITY.md` and `CHANGELOG.md` name 11.2.0 without the note that it is not released, so between the merge and the release they name a version that is not on nuget.org | Release 11.2.0 soon after the merge | S | Owner |
| f | The file is not inside the package; the links from the package readme and from the package release notes (to `CHANGELOG.md`) work after the merge | Merge to the default branch | S | Owner |
| g | English only; no translation exists | None proposed today (owner's decision of 2026-12-22); translate on the request of an authority | None | None |

Priority: 1 for sub-points b, e and f (the merge and the release); 2 for the
others.

### G-AV: Annex V, EU declaration of conformity

Source:
[06-eu-declaration-of-conformity.DRAFT.md](06-eu-declaration-of-conformity.DRAFT.md).

Why it matters: the file is an unsigned template and not a declaration. None
can be drawn up while rows of Annex I have the status "partly met" or "not
met", and none is needed while the publisher is not treated as the
manufacturer.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | The conditions listed at the top of the draft are not fulfilled (the role, the status of every row of Annex I, complete technical documentation, the conformity assessment procedure) | No action before the role changes; then work through that list | L | Owner |
| b | Open values: the full postal address, harmonised standards, further information, the number of the declaration | Fill them at issue | S | Owner |
| c | A lawyer has not read the text | Ask for that review with the legal advice on the role (item G-R) | L | Owner |

Priority: 2 (before the manufacturer role).

### G-14: Art. 14, readiness to report

Source: [08-reporting-procedure.md](08-reporting-procedure.md), section 8.

Why it matters: the deadlines of Art. 14 start when the manufacturer becomes
aware, and the shortest is 24 hours. The procedure applies only in the
manufacturer role.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | The CSIRT, the notification end-point and the account are not recorded, and the login is not tested | Record them and test the login before the role starts | S | Owner |
| b | One person holds every role and there is no deputy | Name a deputy, or record the decision to have none | S | Owner |
| c | The procedure has not been rehearsed | Rehearse it once with a made-up case and record the times | S | Owner |
| d | No channel is registered for a report that an authority forwards ([07-vulnerability-handling.md](07-vulnerability-handling.md), section 2) | Decide which address authorities get | S | Owner |

Priority: 2 (before the manufacturer role).

### G-R: Role of the publisher

Source: [01-scope-and-role.md](01-scope-and-role.md), sections 4.9 and 7.

Why it matters: every item marked "before the manufacturer role" depends on
when that role starts. The reading that the publisher is not the
manufacturer today, and that the steward role does not fit a natural person,
is the owner's reading and was not confirmed by legal advice.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | No legal advice on the role, and on the case in which paid services start | Take legal advice before the paid services start | L | Owner |
| b | This folder is not told when a paid offer starts and what it contains | Tell this folder; sections 4 and 7 of that file are then checked again | S | Owner |
| c | The parameter "Manufacturer" at the top of [CRA-TASK.md](CRA-TASK.md) is still open, although the name was given on 2026-12-22 | Update the parameter; this folder's edit scope did not allow it | S | Owner, or the main session |

Priority: 2 (before the manufacturer role).

## 3. All items by priority

One line for each item. An item with sub-points of different priorities is
listed with its most urgent one; the item says which sub-points are less
urgent. Effort is that of the largest sub-point with a proposed fix.

| Priority | Item | Row or subject | Status in `03` | Largest effort | Who acts first |
| --- | --- | --- | --- | --- | --- |
| 1 | G-I-2a | Part I, (2)(a) | not met | S | Owner, pipeline |
| 1 | G-I-1 | Part I, (1) | partly met | L | Owner |
| 1 | G-I-2b | Part I, (2)(b) | partly met | L | Owner, pipeline |
| 1 | G-I-2c | Part I, (2)(c) | partly met | M | Owner, pipeline |
| 1 | G-I-2f | Part I, (2)(f) | partly met | L | Owner, pipeline |
| 1 | G-II-1 | Part II, (1) | partly met | M | Pipeline, owner |
| 1 | G-II-2 | Part II, (2) | partly met | S | Owner, pipeline |
| 1 | G-II-3 | Part II, (3) | partly met | L | Owner |
| 1 | G-II-4 | Part II, (4) | partly met | S | Owner |
| 1 | G-II-5 | Part II, (5) | partly met | L | Owner |
| 1 | G-II-6 | Part II, (6) | partly met | S | Owner |
| 1 | G-II-7 | Part II, (7) | partly met | L | Owner, pipeline |
| 1 | G-II-8 | Part II, (8) | partly met | S | Owner, pipeline |
| 1 | G-K | Findings of the key and signature tests | not a row | L | Owner, product work |
| 1 | G-A | Open code scanning alerts (4 of 19) | not a row | S | Owner |
| 1 | G-VII | Annex VII | not a row | L | Pipeline, owner |
| 1 | G-AII | Annex II | not a row | S | Owner |
| 2 | G-I-2e | Part I, (2)(e) | partly met | L | Product work |
| 2 | G-I-2h | Part I, (2)(h) | partly met | L | Product work |
| 2 | G-I-2k | Part I, (2)(k) | partly met | L | Product work |
| 2 | G-AV | Annex V | not a row | L | Owner |
| 2 | G-14 | Art. 14 | not a row | S | Owner |
| 2 | G-S | Repository settings | not a row | M | Product work, pipeline, owner |
| 2 | G-R | Role of the publisher | not a row | L | Owner |
| 3 | G-I-2i | Part I, (2)(i) | partly met | S | Product work, owner |
| 3 | G-I-2j | Part I, (2)(j) | partly met | M | Product work |

Count: 26 items. 18 are rows of Annex I (17 "partly met", 1 "not met") and 8
are not. By priority: 17 with priority 1, 7 with priority 2, 2 with
priority 3. Item G-S went from priority 1 to 2 on 2026-12-22, when its
two settings were set.

Most items of priority 1 close with the same three actions of the owner: the
merge to the default branch, the release of 11.2.0 with its checks, and the
decisions on the register entries. The go-ahead for the merge was given on
2026-12-22 (owner's instruction, as the main session relayed it); publishing
to nuget.org needs its own go-ahead. That does not change their status by
itself: each row of [03-annex-I-mapping.md](03-annex-I-mapping.md) is then
read again against its evidence.

## Limits

- The effort and the priority of each item are estimates made for this file
  on 2026-12-22. Nobody outside the project checked them, and the owner has
  not confirmed them.
- The priorities use the residual ratings of
  [02-risk-assessment.md](02-risk-assessment.md), which the owner has not
  confirmed either. A changed rating can change a priority.
- "Must be closed before or at the release of 11.2.0" is read from the rules
  of this folder and from the owner's decisions of 2026-12-22. The owner
  decides what stops a release.
- The grading of the findings of G-K into "medium upward" and "minor" was
  relayed by the main session; its basis is not recorded in this folder.
