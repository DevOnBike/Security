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
  (package version 11.2.0; not released at that time), and the versions on
  nuget.org where an item says so. For the commits after `0153e95` the tests were run
  locally on Windows; CI on commit `7b4204e` ended with success on Linux and
  on Windows (run 51164738911), and for the commits between see the checks
  of pull request #9.
- Update of 2027-01-01. Pull request #9 was merged into `master` on
  2026-12-22 as commit `7a10fc7`, and version 11.2.0 was released from it
  the same day (run 51174842972; release `v11.2.0`; checked on 2027-01-01,
  [evidence/README.md](evidence/README.md), section 3). The sub-points that
  said "merge" or "release 11.2.0" are marked as done, with what is left.
  A review of the released 11.2.0 on 2027-01-01 gave one finding graded
  high and seven graded medium; item G-H is new for them. Efforts and
  priorities were not estimated again, except where a sub-point says so.
  "On this branch" in an item now means "on `master` since commit
  `7a10fc7`" unless the item names 11.3.0 or pull request #14.
- Update of 2027-01-02. The first record of a security review before a
  release is written, for 11.3.0 (not released) at commit `17ebb19`
  ([registers/security-reviews.md](registers/security-reviews.md)). Changed
  for it: item G-II-3 (sub-points a and b; new sub-points h and i), item
  G-I-2a (new sub-point f) and item G-II-1 (sub-point c), because two
  findings of that review are in the released 11.2.0 and have register rows
  (HEIM-2027-004, HEIM-2027-005). No item was added, and no priority
  changed. The other items were not read again for this update.
- Second update of 2027-01-02, for what the branch gained after commit
  `17ebb19` (uncommitted on 2027-01-02): a new namespace for the types that
  hold key material, which is a breaking source change for a caller that
  names `SafeByteArray` or `SafeByteSpan`, and two new public classes.
  Changed for it: item G-II-2 (sub-point c), item G-II-3 (sub-point a) and
  item G-H (sub-point g). No item was added, and no priority changed.
- Third update of 2027-01-02, after the owner's instruction of that day to
  fix findings 1 to 4 of that review (as the main session relayed it). The
  fixes are in the working tree of branch `cra-file`, uncommitted on
  2027-01-02, not pushed and not released. No independent review of them
  is complete. Changed for it: item G-I-2a (sub-point f), item G-II-1
  (sub-point c), item G-II-2 (sub-points a and c), item G-II-3 (sub-points
  a and h; new sub-point j) and item G-H (sub-point g). No item was added,
  and no priority changed.
- Fourth update of 2027-01-02, after the review of those fixes. A review
  by reading is complete; the attacker's pass is not made; the code changed
  after the review. One of its points is a defect of the released 11.2.0
  in the verdict of PDF validation, now register entry HEIM-2027-006,
  fixed in the working tree and not released. Changed for it: item G-I-2a
  (new sub-point g), item G-II-1 (sub-point c), item G-II-2 (sub-point a),
  item G-II-3 (sub-points h and j) and item G-H (sub-point g). No item was
  added, and no priority changed.
- Fifth update of 2027-01-02, for register entry HEIM-2027-007. Changed for
  it: item G-I-2a (new sub-point h), item G-I-2h (new sub-point e), item
  G-II-1 (sub-point c) and item G-II-2 (sub-point a). No item was added, and
  no priority changed.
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
| b | One residual risk is High (C-1). Done on 2026-12-22: 11.2.0 is released with the hardening. The rating is not changed ([02-risk-assessment.md](02-risk-assessment.md), row C-1): no version is deprecated, no advisory is published, and the released 11.2.0 holds the findings of item G-H | Items G-I-2a, sub-points a and b, G-II-4 and G-H | S | Owner, pipeline |
| c | Of the nine findings of the key and signature tests, two are fixed, tested and reviewed, and seven are deferred; none is rated in the assessment | Item G-K | See G-K | Product work, owner |
| d | No independent review of the assessment and no cryptographic review of the constructions; none by an outside party is planned (owner's decision of 2026-12-22) | Keep the decision on record as it is, or order a review of the hybrid constructions (P15-2) and the PDF validator | L | Owner |

Priority: 1 (a residual risk rated High).

### G-I-2a: Part I, (2)(a) No known exploitable vulnerabilities at release (not met)

Why it matters: until 2026-12-22 every version that users could install
contained the known weaknesses of HEIM-2026-001 and HEIM-2026-002
([registers/vulnerabilities.md](registers/vulnerabilities.md)). Since that
day 11.2.0 has their fixes. Since 2027-01-01 that version has eight known
findings of its own (HEIM-2027-001 to HEIM-2027-003), and the earlier
versions are still offered without a deprecation notice. Since 2027-01-02
two more findings in it are registered (HEIM-2027-004, HEIM-2027-005). Their
fixes were written the same day and are not released. Later that day a
third one was registered, HEIM-2027-006, which concerns the verdict "valid"
of PDF validation, and a fourth one, HEIM-2027-007, which concerns processor
time and memory. This is the only row with the status "not met".

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | Done: 11.2.0 was released from the default branch on 2026-12-22 and checked on 2027-01-01 ([evidence/README.md](evidence/README.md), sections 3 and 6). Open since 2027-01-01: the released 11.2.0 holds the findings of HEIM-2027-001 to HEIM-2027-003; their fixes are not committed, not merged and not released | Item G-H, sub-points a and b | S | Main session, owner, pipeline |
| b | The 10.x versions stay on nuget.org with the weaknesses of HEIM-2026-002 and are not marked as deprecated. Read on 2027-01-01, ten days after the release of 11.2.0: no version has a deprecation entry on nuget.org. Version 11.1.0 has the weaknesses of HEIM-2026-001 and is not marked either; no decision on it is recorded | Mark the 10.x versions as deprecated on nuget.org (owner's decision of 2026-12-22: at the release of 11.2.0); decide on 11.1.0 and earlier | S | Owner |
| c | The severity of the entries is a proposal that the owner has not approved; the affected versions of HEIM-2026-002 are not determined | Approve or change the severity; compare the hashers and `EmailFpe` of the released versions with the fix to find the affected versions | S | Owner |
| d | HEIM-2026-003: K-1 and K-4 are fixed in 11.2.0, released on 2026-12-22; seven findings are deferred and are in 11.2.0; the severity is a proposal, the first affected version is not determined, and no decision says whether the fixed findings get an advisory | Item G-K, sub-points a and b | S | Owner |
| e | Done: no code scanning alert is open (read on 2027-01-01) | None | None | None |
| f | Since 2027-01-02: two findings of the security review before 11.3.0 are in the released 11.2.0 (HEIM-2027-004, HEIM-2027-005; the reviewer's grade is medium). They are not rated, not triaged and not fixed, and it is not established whether one of them can be exploited in an application. Corrected later on 2027-01-02: the owner's instruction of that day to fix them is the triage decision (as the main session relayed it), and the fixes are in the working tree of branch `cra-file`: not committed, not merged, not released, and without a complete independent review. They are still not rated. The released 11.2.0 holds both findings until 11.3.0 is on nuget.org, and the product documents describe them before that day ([registers/vulnerabilities.md](registers/vulnerabilities.md), notes "The entries of 2027-01-02, after the fixes") | Item G-II-3, sub-points h and j | See G-II-3 | Owner, main session, pipeline |
| g | Since 2027-01-02, later that day: one more finding is in the released 11.2.0, register entry HEIM-2027-006. PDF validation gave "valid" for one kind of signature that carries content of its own (`CHANGELOG.md`, section 11.3.0, "Security"). The review of the fixes of sub-point f suspected it, and a test of the main session showed it; the review before the release had not found it. It is not rated, and no decision of the owner on it is recorded. The fix is in the working tree of branch `cra-file`: not committed, not released, and not read by an independent party. It is not established whether it can be used against an application, and the first affected version is not determined | The owner's decision and rating (target for the decision: 2027-01-15); an independent review of the fix (item G-II-3, sub-point j); merge and release of 11.3.0; decide on an advisory | S to decide | Owner, main session, pipeline |
| h | Since 2027-01-02: 11.1.0 and 11.2.0 hold register entry HEIM-2027-007, processor time and memory of PDF validation and signing (`CHANGELOG.md`, section 11.3.0, "Security"). The proposed severity (High) is not approved. The first part of the fix is in commit `df0be49`; the second part had an independent read-only review on 2027-01-02, and its points are corrected; the corrections were read by no independent party. The review that found the entry has no record in [registers/security-reviews.md](registers/security-reviews.md) | Approve or change the severity; decide on an advisory and a CVE identifier; an independent read of the last corrections; CI, merge and release of 11.3.0; extend the review record | S to decide; M | Owner, main session, pipeline; then this folder |

Priority: 1 (a known weakness in a released version).

### G-I-2b: Part I, (2)(b) Secure by default configuration (partly met)

Why it matters: an integrator who keeps the defaults should get the safer
behaviour. In the versions before 11.2.0 the PDF validator checks integrity
only by default (P2-3).

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | Done on 2026-12-22: the change of the validation default (commit `49fa812`) is released in 11.2.0. Open since 2027-01-01: findings M3 and M4 (HEIM-2027-002) are in the checks behind two defaults of the released 11.2.0 | Item G-H | S | Main session, owner, pipeline |
| b | Revocation is not checked by default (P2-4) | Decide: keep it off and keep the condition in the user information, or add long-term validation (queued in `docs/hardening-plan.md`) | L | Owner, then product work |
| c | With an empty `TrustedCertificates` the trust store of the operating system is the anchor (P2-3) | Keep as a documented condition of use, or decide to require explicit anchors in a later major version | S to decide | Owner |
| d | The default document limit of 256 MiB is large for a server that takes uploads (P2-1) | Keep the condition in the user information; decide on a lower default | S | Owner, then product work |
| e | The PBKDF2 lower bound on verification is 1 000 iterations (P6-2) | Decide whether to raise the bound; old records then need a migration path | M | Owner, then product work |
| f | Two .NET classes accept a key of another parameter set (finding K-2, deferred by the owner) | Item G-K, sub-point e | S | Product work |

Priority: 1 for sub-point a (released versions); 2 for the others (residual
risks rated Medium).

### G-I-2c: Part I, (2)(c) Vulnerabilities can be addressed by security updates (partly met)

Why it matters: a fix reaches users only as a new package version. The
workflow that makes one has made one release, 11.2.0.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | Done: one release was made with `.github/workflows/publish-nuget.yml` (11.2.0, run 51174842972, 2026-12-22) and checked on 2027-01-01 | None | None | None |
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
| d | Done: the `publish` and `release` jobs ran for 11.2.0 (run 51174842972), and the provenance of the package verifies ([evidence/README.md](evidence/README.md), section 3). Open since 2027-01-01: findings M3, M4 and M6 (HEIM-2027-002) in the signature validation and the time-stamp code | Item G-H | S | Main session, owner, pipeline |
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
| e | In 11.1.0 and 11.2.0 the limits of PDF parsing do not bound the work for a whole document (HEIM-2027-007). No setting is a complete workaround | Item G-I-2a, sub-point h | See G-I-2a | See G-I-2a |

Priority: 2 (P2-1 is rated Medium).

### G-I-2i: Part I, (2)(i) No negative impact on the availability of other services (partly met)

Why it matters: since commit `49fa812` chain building runs with the default
options, on certificates taken from the document. Two settings keep it off
the network. Since commit `97dc89d` a test in the repository observes that
they do (`Tests/PdfSigning/NoNetworkAccessTests.cs`; passed on Linux and on
Windows in run 51164738911 on commit `7b4204e`), so the gap that lowered
this row from "met" is closed. The row stays "partly met" for what that test
does not show. On macOS the four tests are skipped since 2027-01-01: in the
manual run 53180027659 on commit `67cf0ec` the two control tests failed (the
chain engine did not call the listener when it was allowed to; the cause is
not known), so the tests give no evidence for macOS.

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
version contains. Since the release of 11.2.0 an SBOM is kept with one
released version; for the versions before it none exists.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | Done for 11.2.0: two SBOM files are assets of release `v11.2.0` (CycloneDX 1.7; read on 2027-01-01). None for the versions before it | None | None | None |
| b | The SBOM does not list the .NET runtime or the build tools | State the limit with each release (it is in [evidence/README.md](evidence/README.md)), or extend the SBOM | M | Owner, then this folder |
| c | Severity of seven entries only proposed; affected versions of HEIM-2026-002 not determined; HEIM-2026-003 and the three entries of 2027-01-01 without a first affected version or a decision on an advisory. Since 2027-01-02 the register has eight entries: HEIM-2027-004 and HEIM-2027-005 are not rated and not triaged, and their first affected version is not determined. Corrected later on 2027-01-02: the triage decision for the two is the owner's instruction of that day to fix them; they are still not rated, no severity is proposed for them, and no decision says whether they get an advisory. Later still that day: a ninth entry, HEIM-2027-006, with no rating, no recorded decision of the owner and no first affected version (item G-I-2a, sub-point g), and a tenth, HEIM-2027-007, with a proposed severity and a first affected version and no decision on an advisory (item G-I-2a, sub-point h) | Items G-I-2a, sub-point c, G-K, sub-point b, G-H, sub-points c and d, and G-II-3, sub-point h | S | Owner |
| d | Done: no code scanning alert is open (read on 2027-01-01) | None | None | None |

Priority: 1 (sub-point a was due at the release of 11.2.0 and is done; sub-point c is open).

### G-II-2: Part II, (2) Remediate without delay; security updates apart from feature updates (partly met)

Why it matters: the two findings of 2026-12-20 have fixes that users can
install since 2026-12-22. The findings of 2027-01-01 have fixes that users
cannot install.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | Done for HEIM-2026-001 and HEIM-2026-002: released in 11.2.0 on 2026-12-22. Open: the fixes of HEIM-2027-001 to HEIM-2027-003 are not released; the targets give 2027-01-31 for severity high and 2027-04-01 for medium. Added on 2027-01-02: the fixes of HEIM-2027-004 and HEIM-2027-005 are in the working tree and not released; from the triage decision of that day the targets give 2027-02-01 for severity high and 2027-04-02 for medium, and the two entries are not rated. Later still that day: the fix of HEIM-2027-006 is in the working tree too; its targets count from a triage decision that is not recorded, and they lie between 7 days (critical) and 90 days (medium) while it is not rated. The fix of HEIM-2027-007 is not released either; the target is 2027-02-01 if the proposed severity (High) is approved | Item G-H, sub-points a and b; item G-I-2a, sub-points g and h; item G-II-3, sub-points h and j | S | Main session, owner, pipeline |
| b | The time targets of [07-vulnerability-handling.md](07-vulnerability-handling.md), section 3, have never been measured. Done on 2027-01-01 for the two entries of 2026: two days from the finding to the fixed version on nuget.org ([registers/vulnerabilities.md](registers/vulnerabilities.md), notes). The date of a triage decision is not recorded for them | For the entries of 2027-01-01, record the date of the release of 11.3.0 against the targets | S | This folder, after the release |
| c | 11.2.0 mixes security fixes with other changes | For later fixes, release a patch version that holds the fix only. 11.3.0, as it is on branch `cra-file` since 2027-01-02, is not such a version: it holds the fixes of 2027-01-01 together with a new public class and other changes for key material in memory (`CHANGELOG.md`, section 11.3.0); not released. Added later on 2027-01-02, uncommitted: it also holds two more public classes (`SecretVault`, `SealedSecret`) and a breaking source change in a minor version, the namespace `DevOnBike.Heimdall.Primitives` for `SafeByteArray` and `SafeByteSpan` (owner's decision of 2027-01-02). A user whose code names one of the two types must change it to take the security fixes; this is stated in `CHANGELOG.md` and in the package release notes. Added later that day: the fixes of HEIM-2027-004 and HEIM-2027-005 are in the same version | S for each release | Owner |
| d | No fix for the 10.x line | None proposed: the line is not supported (owner's decision of 2026-12-22); see G-I-2a, sub-point b | None | None |

Priority: 1 (a known weakness in a released version).

### G-II-3: Part II, (3) Effective and regular tests and reviews (partly met)

Why it matters: a review before each major and each minor release is
defined. Until 2027-01-02 no record showed that one was made. Since that day
one record exists, for 11.3.0 at commit `17ebb19`
([registers/security-reviews.md](registers/security-reviews.md)). It leaves
six findings open, three of them with the grade medium, and the released
11.2.0 has no record. Corrected later on 2027-01-02: four of the six,
with the three of the grade medium, were fixed in the working tree after
the record. The fixes are later than the reviewed commit, and no
independent review of them is complete (sub-point j).

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | Done on 2027-01-02: the first record is written, for 11.3.0 (not released) at commit `17ebb19`, with the three parts of [07-vulnerability-handling.md](07-vulnerability-handling.md), section 11 ([registers/security-reviews.md](registers/security-reviews.md), review 1). Open: the place of the records is a default of the main session, and the owner has not decided it; the owner's acceptance of the record is not recorded; the record covers commit `17ebb19` only, and the branch holds later changes: commit `e9bacf1` (files moved) and, uncommitted on 2027-01-02, a new namespace for the types that hold key material and two new public classes, `SecretVault` and `SealedSecret` (the record, section 1.10). These are outside the three parts. A review of their diff by a reviewer agent of this project is in progress and has no result; a check of the whole library in a program compiled ahead of time (Native AOT) is in progress and has no result (corrected later on 2027-01-02: that check ended; it was made by hand on two systems, no CI job repeats it, its logs are outside the repository, and `Sources/Main/Main.csproj` does not set `IsAotCompatible`, so no build checks a later change; what was measured and what was not run is in root `README.md`, section "Native AOT", and in the record, section 1.11); no CI run and no macOS run exists for them; since later that day the fixes of findings 1 to 4 are later changes too (sub-point j); it is not decided whether the reviews of the single diffs count as part 1. No record exists for 11.2.0, which was released on 2026-12-22 without one: a review of the released version was made on 2027-01-01 (item G-H), and it is not decided whether it is written up as that record. The open findings are sub-point h | Decide where the records live (the file can be moved); read the record and accept it or return it; review the diff of each change after `17ebb19`, and extend the record or repeat the review if the release commit differs in code from `17ebb19`; decide on a record for 11.2.0 | S | Owner; the main session and this folder for the later changes |
| b | The macOS job does not run for a push or a pull request. Since 2027-01-01 it runs when the workflow is started by hand (`.github/workflows/build.yml`); the last such run is 53210606333 on commit `05d9712`, and none exists for the reviewed commit `17ebb19` (corrected on 2027-01-02; until then this sub-point said that the job is switched off) | Start the workflow by hand on the release commit, or state macOS as not tested in the user information; switch the job on for every push when the hosted runners pick it up | S | Owner |
| c | No fuzz harness and no vectors from NIST ACVP | Items G-I-2j, sub-point a, and G-I-2e, sub-point e | M | Product work |
| d | The coverage figures are from a run before the last product commits | Read them again from a run on the release commit | S | This folder |
| e | No review by a party outside the project, and none is planned | See G-I-1, sub-point d | L | Owner |
| f | Seven findings and three points of the review of the hybrid fix are deferred; the low findings of the review of 2027-01-01 are not started. The code scanning alerts are closed (read on 2027-01-01) | Items G-K and G-H | S | Owner, product work |
| g | The pipeline does not validate signed sample documents with independent tools, although the owner decided that it should ([evidence/README.md](evidence/README.md), section 6) | Add the step to the evidence workflow | M | This folder, with the owner's go-ahead |
| h | The review of 2027-01-02 left six findings open; the record names each by its subject only ([registers/security-reviews.md](registers/security-reviews.md), sections 1.2 and 1.7). Three have the grade medium: one was introduced by branch `cra-file` and is in no released version (no register row), and two are in the released 11.2.0 (register entries HEIM-2027-004 and HEIM-2027-005). Three have the grade low and no register row. For all six: no triage decision, no fix and no go-ahead for a fix; none is reproduced as a test in the repository; it is not established whether one of them can be exploited in an application. The details are outside the repository, with the main session, and not in a private advisory, which is the place that [07-vulnerability-handling.md](07-vulnerability-handling.md), section 7, names. [02-risk-assessment.md](02-risk-assessment.md) is not updated for the two new register rows, which its section 11 asks for. It is not recorded whether 11.3.0 is released with or without the fixes. Corrected later on 2027-01-02: the owner gave the instruction to fix findings 1 to 4 (as the main session relayed it), which is the triage decision for the two register entries, made on the day of the finding. The fixes and their tests are in the working tree, uncommitted (the record, section 1.11), and `CHANGELOG.md`, `docs/hardening-plan.md` and `AGENTS.md` describe the four findings, so they are public with the push and before the release. Open now: findings 5 and 6, graded low, and one new point that came up with the fixes (a public key that a caller gives to the signers and to the key encapsulation); the three are entries of `docs/hardening-plan.md`, not started, named by subject only. Still open from the text above: no private advisory, no rating, the risk assessment, and the checks of the fixes (sub-point j). Corrected later still that day: the review of the fixes added open subjects, so five are open and not started, each an entry of `docs/hardening-plan.md` by subject only: findings 5 and 6, the key that a caller gives, the parameters of an EC key in hybrid decryption, and the point at which the two stacks apply the key bound. The same review led to register entry HEIM-2027-006 (item G-I-2a, sub-point g). [02-risk-assessment.md](02-risk-assessment.md) has a short section for the three entries of that day since then (section 6.26); no rating in it changed | Triage decision for the two register entries (target of [07-vulnerability-handling.md](07-vulnerability-handling.md), section 3: 10 working days from 2027-01-02); decide whether 11.3.0 waits for the fixes, first of all for the finding that the branch itself introduced; go-ahead or refusal for each fix; put the details into a private advisory, or change the rule to what is done; decide whether the low findings get a register row (the same decision as item G-H, sub-point e). After the triage: update the risk assessment and propose a severity | S to decide; M for the fixes | Owner; then product work; then this folder |
| i | What the review of 2027-01-02 did not check ([registers/security-reviews.md](registers/security-reviews.md), sections 1.2, 1.4 and 1.5): part 1 ran on Windows with `net10.0` and, for one probe, in a Linux container, so `net11.0` on Windows, macOS and the rest of Linux were not probed; the reviewing agent did not run the test suite of the repository (CI ran it on Linux and Windows); no macOS run exists for the reviewed commit; since the DevSkim workflow was removed, CodeQL is the only scanner, also for the two files with `unsafe` code, which are new in 11.3.0 | Decide which of these points are checked before the release of 11.3.0, and whether a second scanner is wanted | S to decide; M | Owner, then the main session |
| j | Since 2027-01-02: the fixes of findings 1 to 4 change code that reads data from outside (PDF validation, both time-stamp clients, hybrid decryption), and no independent review of them is complete. The hostile-input agent of this project was started for them and returned no result, because the safeguards of the model stopped the session (the main session's statement); so no attacker's pass of the fixes exists. A narrower review by the agent `reviewer` is in progress and has no result. The rule of `AGENTS.md` ("an independent read-only review before it is called done") and step 5 of [07-vulnerability-handling.md](07-vulnerability-handling.md), section 4, are therefore not met for these fixes. Also without a result on that day, by the main session's statement: 31 mutation runs of the fixes (running), the full test suite on both target frameworks and in the Linux container (not run for this state; the tests of the PDF area and of the post-quantum area passed on Windows with `net11.0`), CI and CodeQL (the state is not pushed), macOS. The review before the release read commit `17ebb19`, which has none of these fixes ([registers/security-reviews.md](registers/security-reviews.md), section 1.11). Corrected later still on 2027-01-02, all by the main session's statement ([registers/security-reviews.md](registers/security-reviews.md), section 1.12): the review by the agent `reviewer` is complete. It read a frozen copy, ran the build and the tests of the two areas, and gave nine points, of which it suspected two and ran none. Eight points are corrected in the working tree and one is open. The mutation runs ended: 39 tried, 38 made a test fail; no test shows that a certificate of the document that the bound refuses stays out of the chain engine. What is still not met: the attacker's pass does not exist (`docs/hardening-plan.md` says that the review by reading took its place; the owner has not decided whether that is enough); the corrections that followed the review, among them the fix of HEIM-2027-006, were read by no independent party; the full suites on both target frameworks and in the Linux container were running and have no result here; no CI, CodeQL or macOS run exists for this state | Before the release of 11.3.0: an attacker's pass of the fixes by a reviewer that can complete it, or the owner's recorded decision to release without one; an independent read of the corrections that came after the review; record the results of the full suites and of CI, with the commit and the run numbers; a test for the mutation that was not caught, or the owner's decision to leave it; decide whether a review of the later diffs takes the place of a repeated part 1 | M | Main session; owner for the decisions; then this folder |

Priority: 1 (sub-point h: two of the findings are in a released version;
sub-point a was due before the release of 11.2.0 and was not done for that
version; sub-point j is open work before the release of 11.3.0).

### G-II-4: Part II, (4) Public disclosure of fixed vulnerabilities (partly met)

Why it matters: users of 11.1.0 and earlier have no public notice that tells
them to update, although the fixed version is on nuget.org since 2026-12-22.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | No advisory is published. The fixed version, 11.2.0, is on nuget.org since 2026-12-22; on 2027-01-01 `gh api repos/DevOnBike/Security/security-advisories` returns an empty list, so no draft is on GitHub either | Publish the two advisories (owner's decision of 2026-12-22: after 11.2.0 is on nuget.org). This folder can prepare the drafts on the owner's request; the owner publishes them | S | Owner |
| b | The findings were described on public branches before a fix was available. The same happened for the findings of 2027-01-01 ([registers/vulnerabilities.md](registers/vulnerabilities.md), notes) | Cannot be undone. Item G-H, sub-point h | None | None |

Priority: 1 (it follows the release of 11.2.0, which is done).

### G-II-5: Part II, (5) Coordinated vulnerability disclosure policy in place and enforced (partly met)

Why it matters: a reporter looks for the policy on the default branch and in
the "Security" tab of the repository. It is on the default branch since
2026-12-22.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | Done on 2026-12-22: `SECURITY.md` is on the default branch since commit `7a10fc7` (read on 2027-01-01 with `git ls-tree origin/master`). The "Security" tab was not opened for this file | None | None | None |
| b | No report has been handled under the policy | None proposed: shown by the first report. A rehearsal with a made-up report is possible | S | Owner |
| c | The wording was not reviewed by a lawyer | Ask for that review with the legal advice on the role (item G-R) | L | Owner |

Priority: 1 until 2026-12-22, when sub-point a was done; 2 for what is left.

### G-II-6: Part II, (6) Sharing of information on vulnerabilities; contact address (partly met)

Why it matters: the two contacts are useful only when a reporter can find
them and a person reads them.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | Done on 2026-12-22: the files that name the contacts are on the default branch | None | None | None |
| b | No report has arrived through either contact; the mailbox was not tested | Send a test message to the address and a test report through the form, and record the result in [07-vulnerability-handling.md](07-vulnerability-handling.md) | S | Owner |

Priority: 1 until 2026-12-22, when sub-point a was done; 2 for what is left.

### G-II-7: Part II, (7) Secure distribution of updates (partly met)

Why it matters: until 2026-12-22 provenance and checksums were proven in a dry run only. They are now checked for one release.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | Done: 11.2.0 was released with the workflow, and on 2027-01-01 the checksum, the provenance and the file from nuget.org were checked ([evidence/README.md](evidence/README.md), sections 3 and 6). The check was made once, by this folder; the repository signature that nuget.org adds was not verified | Repeat the check at each release | S | This folder |
| b | The package has no author signature | See G-I-2f, sub-point e | L | Owner |

Priority: 1 until the check of 2027-01-01; 2 for sub-point b.

### G-II-8: Part II, (8) Updates without delay, free of charge, with advisory messages (partly met)

Why it matters: the same as G-II-2 and G-II-4, seen from the user.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | No advisory message exists | Item G-II-4, sub-point a | S | Owner |
| b | Done on 2026-12-22: the fixes of HEIM-2026-001 and HEIM-2026-002 are released in 11.2.0. Open: the fixes of HEIM-2027-001 to HEIM-2027-003 are not released | Item G-H, sub-points a and b | S | Main session, owner, pipeline |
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
| a | The tests of the fix of K-1 and K-4 ran on Windows (locally) and on Linux and Windows in CI (run 51164738911 on commit `7b4204e`: 1011 tests on `net10.0`, 1035 on `net11.0`, 0 failed), but that commit is not the release commit, the reviewer ran nothing on Linux or macOS, and nothing ran on macOS. Read on 2027-01-01 for the release commit `7a10fc7`: run 51174289833 of the workflow "Tests" ended with success on Linux and on Windows (macOS skipped; its totals were not read), and the test report of the release run 51174842972 shows 1011 tests on `net10.0` and 1035 on `net11.0`, 0 failed, on Linux | macOS when a runner is available | S | Owner |
| b | HEIM-2026-003: the severity is a proposal of the main session (CVSS 4.0 base score 6.3 for K-1 and K-4; "Low" for the seven deferred findings) that the owner has not approved; the affected versions are "up to 11.1.0" without a first version; no decision says whether the fixed findings get an advisory, and 11.2.0 is released without one | Approve or change the proposal; decide on the advisory; K-1 is in the versions before 11.2.0 | S | Owner |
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

### G-H: The findings of the review of the released 11.2.0 (2027-01-01)

Source: [registers/vulnerabilities.md](registers/vulnerabilities.md), entries
HEIM-2027-001 to HEIM-2027-003; [02-risk-assessment.md](02-risk-assessment.md),
section 6.25; `docs/hardening-plan.md`, section "Findings of the review of
the released 11.2.0 (2027-01-01)"; `CHANGELOG.md`, section 11.3.0.

Why it matters: the newest released version has one finding graded high and
seven graded medium, and they are described on a public branch. Owner's
instruction of 2027-01-01 (as the main session relayed it; not verified): fix
them in pull request #14. The fixes and their tests are in the working tree
of branch `cra-file` for 11.3.0; on 2027-01-01 they are not committed, not
merged and not released.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | The fixes are not committed and have no CI run. The result of the independent review of the fixes (two reviewer agents of this project) is not known. The last local run of the suite is planned, not done | Finish the review, run the suite, commit and push; then record the commit, the CI runs and the result of the review in the register | S | Main session, then this folder |
| b | The fixes are not merged and not released | Give or refuse the go-ahead for the merge of pull request #14 and for the publication of 11.3.0; the release run then produces the evidence, and the release is checked as 11.2.0 was ([evidence/README.md](evidence/README.md), section 3). Targets of [07-vulnerability-handling.md](07-vulnerability-handling.md), section 3: 2027-01-31 for severity high, 2027-04-01 for medium | S | Owner, pipeline, this folder |
| c | The severity of the three entries is a proposal (CVSS 4.0 base scores 8.3, 8.2 and 6.9); for HEIM-2027-002 it differs from the reviewers' grade. No decision on advisories or on a CVE identifier | Approve or change the proposals; decide on the advisories | S | Owner |
| d | The first affected version of each finding was not determined | Compare the classes concerned in the earlier versions with the fixes; needed for an advisory | M | This folder, on the owner's request |
| e | The low findings of the review (17 entries in `docs/hardening-plan.md`, by subject only) are not started, have no register row and are not rated; it is not established whether one of them is a vulnerability | Go-ahead for each; decide whether they get a register row, as the deferred findings of HEIM-2026-003 did | S to M each | Owner, then product work |
| f | The reviewers and the local suite ran on Windows. The ML-KEM path of `MlKemEnvelopedCms` cannot run on the CI runners (main session's statement: their OpenSSL is older than 3.5), so CI does not show the fix of H1 at work; it was run by hand in a Linux container. Nothing ran on macOS | A CI job in a container with OpenSSL 3.5 or later for the ML-KEM tests | M | Pipeline, with the owner's go-ahead |
| g | After the merge the records describe 11.2.0 where 11.3.0 differs: the risk rows of [02-risk-assessment.md](02-risk-assessment.md), section 6.25, the rows of [00-inventory.md](00-inventory.md) named at its top, and the conditions of use and the update instructions of [05-user-information.md](05-user-information.md) (new limits: key length of the streaming AEAD, length of FF1 text, accepted digests, time-stamp authorities, time-out). Added on 2027-01-02: the same holds for what the branch gained for key material, part of it uncommitted on that day: the classes `ProtectedSecret`, `SecretVault` and `SealedSecret`, whose limits are not in item 5 of the user information and not in the risk rows on memory (B4-1), and the new namespace of `SafeByteArray` and `SafeByteSpan`, which the user information has only as dated notes. Added later on 2027-01-02, uncommitted: the fixes of findings 1 to 4 of the review of that day add conditions for a user of PDF validation, of the time-stamp clients and of hybrid decryption (bounds on the key of a signer and of a time-stamp authority, the content type of a signature, the type of the ephemeral key; later still that day also: an EC key must name its curve, the bound holds for the chain step, and a signature that carries content is refused); the user information has them only as a dated note, and the risk rows do not have them | Assess the rows again and update the three files against the committed code | M | This folder, after the merge |
| h | The findings were described on a public branch before a fixed version exists, and the fix was not made in the private fork of an advisory ([07-vulnerability-handling.md](07-vulnerability-handling.md), section 4, step 1). It is the second time | Decide whether the rule stays as written, with fixes made in a private fork from now on, or whether it is changed to what is done | S | Owner |
| i | `docs/hardening-plan.md` records two changes of outside guidance read on 2027-01-01 (a NIST page on the transition to post-quantum algorithms; CVE entries for Bouncy Castle versions before the pinned 2.7.0). They are not assessed in this folder and were not verified for it | Decide what follows for the library; then update [02-risk-assessment.md](02-risk-assessment.md), rows B6-1 and P15-2, and the user information | M | Owner, then this folder |

Priority: 1 (a known weakness in a released version).

### G-A: The open code scanning alerts

Source: [00-inventory.md](00-inventory.md), section 6.3; risk C-2.

Why it matters: open alerts hide a new alert, and three of them pointed at a
real setting of `.github/workflows/build.yml` on `master`. Of the 19 alerts
read on 2026-12-22, 15 were dismissed that day with a reason each, and 4
stayed open until the merge. Read on 2027-01-01: none is open.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | Done on 2026-12-22: 15 DevSkim alerts dismissed with a reason each (12 DS172412, 2 DS173237, 1 DS440100; read back with `gh api`), and the line of `cleanup.ps1` removed on this branch (commit `03e6006`). Open: 4 alerts. The three CodeQL alerts are expected to close after the merge (not verified); the alert of `cleanup.ps1` does not close by itself, because DevSkim no longer runs | Done. Read on 2027-01-01 with `gh api`: GitHub closed the three CodeQL alerts as fixed on 2026-12-22 after the merge, and the alert of `cleanup.ps1` was dismissed that day with the reason "won't fix"; its line is gone from `master`. Nobody outside the project checked the 16 dismissals | None | None |

Priority: was 1. The item is done; it stays in this list as a record. The
review of the open alerts remains a part of the review before a release
([07-vulnerability-handling.md](07-vulnerability-handling.md), section 11).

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
| a | Done for 11.2.0: the component list (SBOM), the test report and the scan report are assets of release `v11.2.0` (read on 2027-01-01). None for the versions before it | None | None | None |
| b | Item 1(d): the gaps of the user information | Item G-AII | See G-AII | Owner |
| c | Item 2(a): no single architecture description and no diagram | Write one document from the files that item 2(a) names | M | This folder, on the owner's request |
| d | Item 2(b): the process was never used for a report from outside; no notification end-point. `SECURITY.md` is on the default branch since 2026-12-22 | Items G-II-5 and G-14 | See those | Owner |
| e | Item 2(c): no monitoring of the released package beyond the dependency scan and Dependabot; builds are not checked for reproducibility. The release jobs ran once, for 11.2.0 (run 51174842972) | Decide whether more monitoring is needed | S | Owner |
| f | Item 4: the support of .NET 10 and .NET 11 by Microsoft ends on November 14, 2028 (read on 2026-12-22), about three years before the declared end of the 11.x line (December 2031), and what support means after that date is not decided; the Bouncy Castle project states no support period; the expected time of use and the fit with Art. 13(8) and 13(10) are not answered | Decide how the 11.x line is supported after November 2028 (for example a later line that targets a supported runtime), and answer the open questions of [09-support-period.md](09-support-period.md), section 4 | M | Owner |
| g | Item 5: no published reference of a harmonised standard, and no published simplified format of Art. 33(5), was found on the Commission's pages on 2026-12-22; the Official Journal itself was not searched | Search the Official Journal before the manufacturer role starts | S | Owner |
| h | Item 6: no test by a party outside the project; no test report for the vulnerability handling process | See G-I-1, sub-point d, and G-II-5, sub-point b | L | Owner |
| i | Item 7 (missing): no declaration | Item G-AV | See G-AV | Owner |
| j | Keeping: the mirror on a second hosting provider is not set up; nothing says what happens to the material if the business stops | Set up the mirror; record the provider, the account and how it is updated; decide the second point | S | Owner |

Priority: 2 (before the manufacturer role). Sub-point a had priority 1 and
is done.

### G-AII: Annex II, information and instructions to the user

Source: [05-user-information.md](05-user-information.md), "Gaps of this
file".

Why it matters: the user information carries the conditions of secure use
that the library cannot enforce.

| # | What is missing | Proposed fix | Effort | Who acts |
| --- | --- | --- | --- | --- |
| a | Item 1: the address is a city only | Give the full postal address | S | Owner |
| b | Done on 2026-12-22: the changes behind points 2 and 6 and the new documentation comments are released in 11.2.0. Open since 2027-01-01: the fixes of HEIM-2027-001 to HEIM-2027-003 change limits and defaults that item 5 and item 8 describe, and the file does not show them | Item G-H, sub-point g | S | This folder, after the merge |
| c | Item 5: the conditions do not cover the seven deferred findings; the owner has not decided which of them becomes a condition of use | When a deferred finding is documented and not fixed (recommended for K-8 and K-9), add it as a condition | S | This folder, after the owner's decision |
| d | Item 6: no declaration exists | Item G-AV | See G-AV | Owner |
| e | Done on 2026-12-22: the version that users of 10.x are sent to, 11.2.0, is on nuget.org; it reached nuget.org about five minutes after the merge. On 2027-01-01 that version has known findings of its own (item G-H) | Item G-H | S | Owner |
| f | The file is not inside the package. Done on 2026-12-22: the files that the package readme and the package release notes link to are on the default branch (`git ls-tree origin/master`); the links themselves were not opened for this file | None | None | None |
| g | English only; no translation exists | None proposed today (owner's decision of 2026-12-22); translate on the request of an authority | None | None |

Priority: 2. Sub-points b, e and f had priority 1 and are done for 11.2.0;
what is open in them belongs to item G-H.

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
| 2 | G-II-5 | Part II, (5) | partly met | L | Owner |
| 2 | G-II-6 | Part II, (6) | partly met | S | Owner |
| 2 | G-II-7 | Part II, (7) | partly met | L | Owner, pipeline |
| 1 | G-II-8 | Part II, (8) | partly met | S | Owner, pipeline |
| 1 | G-K | Findings of the key and signature tests | not a row | L | Owner, product work |
| 1 | G-H | Findings of the review of the released 11.2.0 | not a row | M | Main session, owner |
| Done | G-A | Code scanning alerts (none open since 2026-12-22) | not a row | None | None |
| 2 | G-VII | Annex VII | not a row | L | Pipeline, owner |
| 2 | G-AII | Annex II | not a row | S | Owner |
| 2 | G-I-2e | Part I, (2)(e) | partly met | L | Product work |
| 2 | G-I-2h | Part I, (2)(h) | partly met | L | Product work |
| 2 | G-I-2k | Part I, (2)(k) | partly met | L | Product work |
| 2 | G-AV | Annex V | not a row | L | Owner |
| 2 | G-14 | Art. 14 | not a row | S | Owner |
| 2 | G-S | Repository settings | not a row | M | Product work, pipeline, owner |
| 2 | G-R | Role of the publisher | not a row | L | Owner |
| 3 | G-I-2i | Part I, (2)(i) | partly met | S | Product work, owner |
| 3 | G-I-2j | Part I, (2)(j) | partly met | M | Product work |

Count: 27 items since 2027-01-01 (26 before; item G-H is new). 18 are rows
of Annex I (17 "partly met", 1 "not met") and 9 are not. Item G-S went from
priority 1 to 2 on 2026-12-22, when its two settings were set.

Changed on 2027-01-01: G-H is added with priority 1, G-A is marked as done,
and five items went from priority 1 to 2, because the sub-point that gave
them priority 1 is done (G-II-5, G-II-6, G-II-7, G-VII and G-AII; the table
keeps its order). By priority now: 12 items with priority 1, 12 with
priority 2, 2 with priority 3, and 1 done. The other priorities were not
estimated again.

Most items of priority 1 close with the same three actions of the owner: the
merge to the default branch, the release of 11.2.0 with its checks, and the
decisions on the register entries. The go-ahead for the merge was given on
2026-12-22 (owner's instruction, as the main session relayed it); publishing
to nuget.org needs its own go-ahead. That does not change their status by
itself: each row of [03-annex-I-mapping.md](03-annex-I-mapping.md) is then
read again against its evidence.

State on 2027-01-01: the first two actions are done (merge and release on
2026-12-22; the release was checked on 2027-01-01). The third is open: no
proposed severity is approved, no advisory is published and no version is
deprecated. The rows of [03-annex-I-mapping.md](03-annex-I-mapping.md) were
read again; no status changed, because the release closed some gaps and the
review of 2027-01-01 opened others. What is open now is mostly in item G-H
and in the decisions on the register entries.

Changed on 2027-01-02: the count and the priorities are as before (27 items;
12 with priority 1, 12 with priority 2, 2 with priority 3, and 1 done). Item
G-II-3 keeps priority 1: its sub-point a is done for 11.3.0 at commit
`17ebb19` and open for 11.2.0, and its new sub-point h holds the six open
findings of the review of that day, two of which are in the released 11.2.0
(register entries HEIM-2027-004 and HEIM-2027-005; item G-I-2a, sub-point
f). The status of Part II, point (3), in
[03-annex-I-mapping.md](03-annex-I-mapping.md) stays "partly met".

Changed later on 2027-01-02: four of the six findings are fixed in the
working tree, and the fixes are not committed, not reviewed to the end and
not released. The count and the priorities are as before. No status
changed: a fix that users cannot install closes no gap of item G-I-2a, and
item G-II-3 gained sub-point j.

Changed later still on 2027-01-02: the review of the fixes is complete, the
code changed after it, and the released 11.2.0 has one more registered
finding (HEIM-2027-006; item G-I-2a, new sub-point g). The count and the
priorities are as before, and no status changed.

Changed last on 2027-01-02: one more registered finding in 11.1.0 and 11.2.0
(HEIM-2027-007; item G-I-2a, new sub-point h). The count and the priorities
are as before, and no status changed.

## Limits

- The effort and the priority of each item are estimates made for this file
  on 2026-12-22. Nobody outside the project checked them, and the owner has
  not confirmed them.
- The priorities use the residual ratings of
  [02-risk-assessment.md](02-risk-assessment.md), which the owner has not
  confirmed either. A changed rating can change a priority.
- The update of 2027-01-01 ran no test. The release facts were read that day
  with `gh`, `git` and the public interface of nuget.org; what it says about
  the findings of 2027-01-01 and their fixes is recorded as the main
  session, `CHANGELOG.md` and `docs/hardening-plan.md` state it.
- The update of 2027-01-02 ran no test. The commits, the workflow runs with
  their artefacts, the alerts and the pull requests were read that day with
  `git` and `gh`. What it says about part 1 of the review (the method, the
  six findings, their grades and what was not checked) is recorded as the
  main session stated it; the report of the reviewing agent was not read
  ([registers/security-reviews.md](registers/security-reviews.md),
  section 1.8).
- The third update of 2027-01-02 ran no test and no build. The fixes were
  read in the working tree while the main session still changed it. The
  owner's instruction, the state of each check, the two reviews and the
  Native AOT check are recorded as the main session stated them.
- The fourth update of 2027-01-02 ran no test and no build either. The
  review of the fixes, its nine points, the tests that showed two of them
  and the mutation runs are recorded as the main session stated them; the
  report of the reviewing agent was not read. Read for it: the changed
  code, the names of the tests, and the validators of the released version
  at `origin/master`.
- "Must be closed before or at the release of 11.2.0" is read from the rules
  of this folder and from the owner's decisions of 2026-12-22. The owner
  decides what stops a release.
- The grading of the findings of G-K into "medium upward" and "minor" was
  relayed by the main session; its basis is not recorded in this folder.
