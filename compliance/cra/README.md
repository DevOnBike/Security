# CRA evidence folder for `DevOnBike.Heimdall`

This folder holds the evidence and the working documents for Regulation (EU)
2024/2847 (Cyber Resilience Act) for the NuGet package `DevOnBike.Heimdall`.
The plan and the progress are in [CRA-TASK.md](CRA-TASK.md).

Read this first:

- **This folder makes no statement that the product meets the regulation.**
  Each requirement has its own status below, with evidence or a gap.
- **It is a voluntary record.** The owner decided on 2026-12-22 that the
  publisher is not treated as the manufacturer today; the folder is prepared
  for that role ([01-scope-and-role.md](01-scope-and-role.md), sections 4.9
  and 7). The publisher is a sole proprietorship, a natural person who does
  business (owner's statement, not verified).
- The folder is not complete: the gaps are listed in [GAPS.md](GAPS.md),
  which says for each gap who acts.

## Index

| File | Content | Task | State |
| --- | --- | --- | --- |
| [CRA-TASK.md](CRA-TASK.md) | The rules, the nine tasks and their results | | T1 to T9 checked off |
| [00-inventory.md](00-inventory.md) | What is released, the pipeline, dependencies, network and defaults, inputs from outside, existing security material | T1 | Done; most tables describe `master` before the merge of 2026-12-22; the rows read again on 2027-01-01 are dated |
| [01-scope-and-role.md](01-scope-and-role.md) | Product with digital elements, manufacturer, category; the owner's decisions | T5 | Done; the steward role does not fit (the publisher is not a legal person); legal advice is open |
| [02-risk-assessment.md](02-risk-assessment.md) | Assets, trust boundaries, threats, ratings, treatment, residual risks | T6 | Done; ratings not confirmed by the owner |
| [03-annex-I-mapping.md](03-annex-I-mapping.md) | One row for each requirement of Annex I, with status, evidence and gap | T7 | Done |
| [04-technical-documentation.md](04-technical-documentation.md) | Skeleton that follows Annex VII: where each item is, what is missing, how documents and evidence are kept | T8 | Done; one item missing, nine in part |
| [05-user-information.md](05-user-information.md) | The items of Annex II: contact, identification, purpose, conditions of use, support, instructions | T8 | Done; full postal address missing |
| [06-eu-declaration-of-conformity.DRAFT.md](06-eu-declaration-of-conformity.DRAFT.md) | Empty template with the structure of Annex V. Not a declaration | T8 | Done; not issued, not signed |
| [07-vulnerability-handling.md](07-vulnerability-handling.md) | Intake, triage, fix, release, advisory; coordinated disclosure policy | T4 | Done; not used for a report from outside |
| [08-reporting-procedure.md](08-reporting-procedure.md) | Procedure for Art. 14: roles, deadlines, steps, templates | T4 | Done; applies only in the manufacturer or steward role |
| [09-support-period.md](09-support-period.md) | The support period and how it was set | T4 | Done; value set by the owner: 11.x only |
| [registers/vulnerabilities.md](registers/vulnerabilities.md) | One row for each report or finding | T4 | 10 entries since 2027-01-02, all open. Seven have a proposed severity, not approved. The three of 2026: fixed in 11.2.0, released on 2026-12-22 (seven findings of the third are deferred); no advisory. The three of 2027-01-01: fixed on branch `cra-file` for 11.3.0 (commit `dc8c2ef`, pull request #14; corrected on 2027-01-02, until then "not committed"); not merged, not released. The two of 2027-01-02 (findings of the review before 11.3.0 that are in the released 11.2.0): not rated, not triaged, not fixed (corrected later that day: the owner's instruction to fix them is the triage decision; the fixes are in the working tree of branch `cra-file`, not committed, not released, and without a complete independent review; not rated). A third entry of that day, HEIM-2027-006, comes from the review of those fixes: a defect of 11.2.0 in the verdict of PDF validation; not rated, no recorded decision of the owner, fixed in the working tree, not released. Later that day: the fixes of these three are committed (`673ff9c`). The fourth of that day, HEIM-2027-007: processor time and memory of PDF validation and signing in 11.1.0 and 11.2.0; fix on branch `cra-file`; not released |
| [registers/security-reviews.md](registers/security-reviews.md) | The records of the security review before a major or minor release ([07-vulnerability-handling.md](07-vulnerability-handling.md), section 11) | None; owner's decision of 2026-12-22 | One record, of 2027-01-02, for 11.3.0 (not released) at commit `17ebb19`; six findings open, three of them with the grade medium (corrected later that day: four of them, with the three of the grade medium, were fixed in the working tree after the record; the fixes are outside the reviewed commit, and no independent review of them is complete; section 1.11 of the record; later still: a review of the fixes by reading is complete, the code changed after it, and no attacker's pass exists; section 1.12). No record for 11.2.0. The place of the file is a default of the main session; the owner has not decided it |
| [evidence/README.md](evidence/README.md) | Which evidence the pipeline produces, where it is kept, how to check a package | T2, T3 | Done; one release made with the pipeline (11.2.0, 2026-12-22), checked on 2027-01-01 |
| [GAPS.md](GAPS.md) | One item for each "partly met" or "not met" row of Annex I, and the gaps outside Annex I; what is missing, proposed fix, effort, priority | T9 | Written; no gap is fixed by it; updated on 2027-01-01 |

Related files outside this folder: `SECURITY.md` (how to report a
vulnerability, supported versions), `.github/workflows/cra-evidence.yml` and
`.github/workflows/publish-nuget.yml` (the evidence and release pipeline),
`docs/hardening-plan.md` (the product hardening and what is queued).

## Status against Annex I

Details, the evidence in full and the meaning of each status are in
[03-annex-I-mapping.md](03-annex-I-mapping.md). State: commit `7b4204e` on branch
`cra-file`, with the owner's decisions of 2026-12-22 (second round, and the
third message on the findings of the key and signature tests; fourth
message on five closing items). The workflow
runs named are those of commit `0153e95`. For the commits after it the
suite was run locally on Windows (1011 tests on `net10.0`, 1035 on
`net11.0`, 0 failed); CI on commit `7b4204e` ended with success on Linux and
on Windows with the same totals (run 51164738911), and for the commits
between see the checks of pull request #9.
Correction of 2027-01-01. Until that day this file said that version 11.2.0
is not released and has no release date. Read on 2027-01-01: pull request #9
was merged into `master` on 2026-12-22 as one commit, `7a10fc7`; run
51174842972 of the release workflow published 11.2.0 to nuget.org the same
day and made the release `v11.2.0` with the evidence, which was checked on
2027-01-01 ([evidence/README.md](evidence/README.md), section 3). No
advisory is published and no version is marked as deprecated on nuget.org.

State on 2027-01-01 beyond that: a review of the released 11.2.0 gave one
finding graded high and seven graded medium (register entries HEIM-2027-001
to HEIM-2027-003). Their fixes are in the working tree of branch `cra-file`
for version 11.3.0 (pull request #14); they are not committed, not merged
and not released, and the merge and the publication each need the owner's
go-ahead. The rows below were read again against these facts. No status
changed: the release closed some gaps and the review opened others. In the
rows, "on this branch" now means "on `master` since commit `7a10fc7`" unless
the row names 11.3.0.

The number of the next version: it was 11.2.1 on 2027-01-01. On 2027-01-02 the
owner changed it to 11.3.0, because the branch also holds a new public class
(`ProtectedSecret`). Each mention of the next version in this folder was
changed to 11.3.0 on that day, also in statements that are dated 2027-01-01.
No version 11.2.1 exists.

State on 2027-01-02, later that day: the security review before a minor
release was made for 11.3.0 at commit `17ebb19`, and its record is written
([registers/security-reviews.md](registers/security-reviews.md)). It leaves
six findings open. Three have the grade medium: one was introduced by the
branch, and two are in the released 11.2.0 (register entries HEIM-2027-004
and HEIM-2027-005). The record names the findings by their subject only and
gives no verdict on the release: that decision is the owner's and is not
recorded. The rows of Part I (2)(a) and of Part II (1) and (3) below were
updated for it. No status changed. The other rows were not read again;
where they say that the fixes of 2027-01-01 are "in the working tree", that
was the state of 2027-01-01 (they are in commit `dc8c2ef` of pull request
#14 since that day; not merged, not released).

After the reviewed commit the branch gained more, uncommitted on 2027-01-02:
the namespace `DevOnBike.Heimdall.Primitives` for the types that hold key
material, and two new public classes, `SecretVault` and `SealedSecret`. The
namespace is a breaking source change in a minor version: code that names
`SafeByteArray` or `SafeByteSpan`, which are public in 11.2.0, needs a new
`using` and a new compile (`CHANGELOG.md`, section 11.3.0, "Read before you
update"). These changes are outside the three parts of the review; a review
of their diff is in progress and has no result, and no CI run exists for
them ([registers/security-reviews.md](registers/security-reviews.md),
section 1.10). Updated for it: [00-inventory.md](00-inventory.md),
[04-technical-documentation.md](04-technical-documentation.md),
[05-user-information.md](05-user-information.md), and the rows of Part II
(2) and (3) below. No status changed.

Later on 2027-01-02 the owner gave the instruction to fix findings 1 to 4
of that review (as the main session relayed it), and the main session wrote
the fixes. They are in the working tree of branch `cra-file`, uncommitted
on 2027-01-02: bounds on the key of a signer and of a time-stamp authority
(`Sources/Main/PdfSigning/PublicKeyBounds.cs`), a rule on the content type
of a PDF signature, and a check of the type of the ephemeral key in hybrid
decryption. Each can refuse input that 11.2.0 accepted (`CHANGELOG.md`,
section 11.3.0, "Read before you update";
[05-user-information.md](05-user-information.md)). Findings 5 and 6 are
open. The fixes are outside the reviewed commit, and no independent review
of them is complete: the attacker's pass returned no result, a narrower
review is in progress, and the mutation runs, the full test suites and CI
have no result for this state
([registers/security-reviews.md](registers/security-reviews.md),
section 1.11; [GAPS.md](GAPS.md), item G-II-3, sub-point j). The same
section records a check of the library as a program compiled ahead of time
(Native AOT), made by hand on that day; root `README.md`, section "Native
AOT", says what was measured and what was not. Updated for it: the two
registers, [07-vulnerability-handling.md](07-vulnerability-handling.md),
[GAPS.md](GAPS.md), [03-annex-I-mapping.md](03-annex-I-mapping.md),
[00-inventory.md](00-inventory.md),
[05-user-information.md](05-user-information.md), and the rows of Part I
(2)(a) and of Part II (2) and (3) below. No status changed.

Later still on 2027-01-02 the review of those fixes ended (the main
session's statement). The attacker's pass returned no result and was not
repeated. The agent `reviewer` read a frozen copy and gave nine points;
eight are corrected in the working tree, and one is open. One point is a
defect of the released 11.2.0 that the review before the release had not
found: PDF validation gave "valid" for one kind of signature that carries
content of its own. It is register entry HEIM-2027-006: not rated, no
decision of the owner recorded, fixed in the working tree, not released.
The corrections that followed the review were read by no independent
party, and the full test suites were running when this was written
([registers/security-reviews.md](registers/security-reviews.md),
section 1.12; [GAPS.md](GAPS.md), items G-I-2a, sub-point g, and G-II-3,
sub-point j). Updated for it: the files named above and
[02-risk-assessment.md](02-risk-assessment.md) (section 6.26). No status
changed.

The last entry of 2027-01-02 is HEIM-2027-007: processor time and memory
that one PDF document can cost in 11.1.0 and 11.2.0. A severity is proposed
(High) and not approved. Updated for it: the register,
[02-risk-assessment.md](02-risk-assessment.md),
[03-annex-I-mapping.md](03-annex-I-mapping.md),
[05-user-information.md](05-user-information.md),
[07-vulnerability-handling.md](07-vulnerability-handling.md),
[GAPS.md](GAPS.md) and the rows below. No status changed.

How to find a commit that this folder names: the commit ids (for example
`886797c`) are commits of the branch `cra-file` of pull request #9. The
owner instructed a squash merge of that pull request. After a squash merge
those commits are not ancestors of `master`; they stay reachable through
the pull request (`gh pr view 9 --json commits`, or its "Commits" page).
The squash merge was made on 2026-12-22; its commit on `master` is
`7a10fc7`. Commit `96e4129` and the later ones belong to pull request #14.

| Status | Requirements |
| --- | --- |
| met | 1 |
| partly met | 17 |
| not met | 1 |
| not applicable (confirmed by the owner on 2026-12-22; the owner's reading) | 3 |

### Part I: properties of the product

| Requirement | Status | Evidence | Gap | Next step |
| --- | --- | --- | --- | --- |
| I (1) Security appropriate to the risks | partly met | [02-risk-assessment.md](02-risk-assessment.md); 866 and 890 tests pass on commit `0153e95` (runs 51146982144, 51146982080) | Ratings not confirmed; one High and 21 Medium residual risks; of nine findings of the key and signature tests, two fixed, tested and reviewed (commits `886797c`, `d00ce82`) and seven deferred; no outside review, and none planned; a review of the released 11.2.0 on 2027-01-01 gave eight findings from medium upward (HEIM-2027-001 to HEIM-2027-003), fixed in the working tree for 11.3.0 and not released | Read the assessment and confirm the ratings; decide on the rows of its section 8 that are still open; after the merge of 11.3.0 the rows of its section 6.25 are assessed again |
| I (2)(a) No known exploitable vulnerabilities at release | not met | Corrected on 2027-01-01: the fixes of HEIM-2026-001 and HEIM-2026-002 are in 11.2.0, released on 2026-12-22 (run 51174842972); the scan report of that release is clean; no code scanning alert is open | The released 11.2.0 holds the findings of HEIM-2027-001 to HEIM-2027-003 (one graded high, seven medium; fixes not released) and the seven deferred findings of HEIM-2026-003; the earlier versions lack the fixes of 2026 and are not marked as deprecated; 10.x gets no fix; severity only proposed; no advisory. Since 2027-01-02: two more findings in 11.2.0 are registered (HEIM-2027-004, HEIM-2027-005; not rated, not triaged, not fixed), and the reviewed commit of 11.3.0 holds one open finding of its own with the grade medium. Corrected later that day: the three are fixed in the working tree (not committed, not released, no complete independent review); 11.2.0 holds the two as before. Later still: one more finding in 11.2.0 is registered (HEIM-2027-006, the verdict of PDF validation for a signature that carries content; not rated; fixed in the working tree), and another in 11.1.0 and 11.2.0 (HEIM-2027-007, processor time and memory of PDF validation and signing; proposed severity High; fix not released) | Triage and decisions on the findings of 2027-01-02; merge and release 11.3.0 (owner's go-ahead); mark 10.x as deprecated; approval of the proposed severity; advisories. Later on 2027-01-02: the fixes of the three medium findings of that day are in the working tree, not released; before the release they need a complete independent review ([GAPS.md](GAPS.md), item G-II-3, sub-point j) |
| I (2)(b) Secure by default configuration | partly met | Defaults in [00-inventory.md](00-inventory.md), section 4.2; `ValidationOptions_Should_BeSafeByDefault`; certificate chain checked by default in 11.2.0 (commit `49fa812`, reviewed) | Revocation not checked by default; broad trust store when no anchors are given; another parameter set accepted by two .NET classes (K-2, deferred); findings M3 and M4 of 2027-01-01 in the released 11.2.0 (the change of the default is released since 2026-12-22; corrected on 2027-01-01) | Release 11.3.0; go-ahead for the deferred work on K-2 |
| I (2)(c) Security updates possible | partly met | `.github/workflows/publish-nuget.yml`; `SECURITY.md` | Only 11.x gets updates, and the API change from 10.x was not checked; 10.x is not marked as deprecated (one release was made with the pipeline, 11.2.0, run 51174842972; corrected on 2027-01-01) | Mark 10.x as deprecated; compare the public API of 10.x and 11.x |
| I (2)(d) Protection from unauthorised access | not applicable | The library has no users or accounts | | None; confirmed on 2026-12-22 |
| I (2)(e) Confidentiality | partly met | Ciphers with known-answer and cross-implementation tests; key buffers zeroed; hostile points refused (`Tests/Pqc/HostileKeyAndSignatureTests.cs`) | No associated data; missing test vectors; hybrid key bound to the encapsulations (K-1; commits `886797c`, `d00ce82`; tested and reviewed), not to the recipient's public keys; earlier ciphertexts still read by default; findings H1, M1 and M7 of 2027-01-01 in the released 11.2.0 | Release 11.3.0; go-ahead for the queued and the deferred product work (K-8; binding of the public keys in 12.0) |
| I (2)(f) Integrity | partly met | Tamper tests; PDF validator policy; build provenance (dry run 51097220172; release 11.2.0, checked on 2027-01-01) | Later PDF revisions not evaluated; open findings in signature verification (K-2, K-3, K-9, deferred); no author signature; findings M3, M4 and M6 of 2027-01-01 in the released 11.2.0 (the release jobs ran for 11.2.0; corrected on 2027-01-01) | Release 11.3.0; go-ahead for the queued and the deferred work |
| I (2)(g) Data minimisation | met | No storage, no telemetry; only a digest goes to a time-stamping authority | None known | None |
| I (2)(h) Availability | partly met | `PdfLimits.cs`, bounds on password records, damage tests; `MaxDocumentLength` and `MaxChainCertificates` for validation (commit `49fa812`); hostile-input tests for keys and signatures | Validation holds the document in memory and the default limit is 256 MiB; exception types for bad keys and ciphertexts not unified (K-5 to K-7, deferred; K-4 fixed and tested); two points of the review of the hybrid fix deferred (R-4, R-5); no fuzz harness; findings M2 and M5 of 2027-01-01 in the released 11.2.0; the limits of 11.1.0 and 11.2.0 do not bound the work for a whole PDF document (HEIM-2027-007) | Release 11.3.0; go-ahead for a fuzz harness, for streaming validation and for the deferred work |
| I (2)(i) No negative impact on other services | partly met | No listener; time-stamping, certificate downloads and revocation checks off by default | A test observes it since commit `97dc89d` (`Tests/PdfSigning/NoNetworkAccessTests.cs`; passed on Linux and Windows, run 51164738911). Left: macOS not tested; the chain of a time-stamp token not covered | Go-ahead for the time-stamp case; decide on macOS |
| I (2)(j) Limited attack surface | partly met | No listener, `unsafe` code in two files only (since 2027-01-01; none before), network features off by default | Hand-written PDF parser without a fuzz harness; time-stamping over `http` (risk accepted by the owner) | Go-ahead for a fuzz harness |
| I (2)(k) Reduced impact of an incident | partly met | Zeroed key buffers, fail-closed validator, fixed limits | No help to separate contexts under one key | Go-ahead for associated data (12.0) |
| I (2)(l) Recording and monitoring | not applicable | The library has no log; it reports to the caller | | None; confirmed on 2026-12-22 |
| I (2)(m) Secure removal of data and settings | not applicable | The library keeps no data or settings | | None; confirmed on 2026-12-22 |

### Part II: vulnerability handling

| Requirement | Status | Evidence | Gap | Next step |
| --- | --- | --- | --- | --- |
| II (1) Vulnerabilities and components documented; SBOM | partly met | [registers/vulnerabilities.md](registers/vulnerabilities.md) (10 entries since 2027-01-02); SBOM files of release `v11.2.0` | SBOM for 11.2.0 only, and without the runtime and the build tools; severity only proposed for seven entries, and three of 2027-01-02 not rated (the owner's instruction to fix is the triage decision for two of them, and none is recorded for HEIM-2027-006); eight entries without a first affected version, and eight without a decision on an advisory; the low findings of 2027-01-01 have no register row (corrected on 2027-01-01: an SBOM exists for a released version, and no alert is open) | Approval of the proposed severity; decisions on advisories |
| II (2) Remediation without delay | partly met | [07-vulnerability-handling.md](07-vulnerability-handling.md), sections 3 to 5; fixes on this branch | The fixes of the three entries of 2027-01-01 are not released; no fix for 10.x, which is not supported (corrected on 2027-01-01: the fixes of 2026 were released two days after the findings); 11.3.0 holds the fixes together with new classes and, uncommitted on 2027-01-02, a change of namespace that needs a source change in a caller that names `SafeByteArray` or `SafeByteSpan`; the fixes of the four entries of 2027-01-02 are on branch `cra-file` and not released | Commit, merge and release 11.3.0 (owner's go-ahead) |
| II (3) Regular tests and reviews | partly met | CI on Linux and Windows, CodeQL, hostile-input tests, coverage 90.5 %; review of the validator change; a review before each major and minor release is defined ([07-vulnerability-handling.md](07-vulnerability-handling.md), section 11); since 2027-01-02 the first record of one, for 11.3.0 at commit `17ebb19` ([registers/security-reviews.md](registers/security-reviews.md); CI runs 53213419193 and 53213419164 on that commit) | Corrected on 2027-01-02: one record exists, for 11.3.0; none for 11.2.0, which was released without one; the review of 2027-01-01 came after the release and found eight findings from medium upward; the record of 2027-01-02 leaves six findings open, three with the grade medium, and covers commit `17ebb19` only (the later changes, uncommitted on 2027-01-02, have a review in progress and no result), and the owner's acceptance of it is not recorded; corrected later that day: four of the six findings are fixed in the working tree, after the reviewed commit, and no independent review of the fixes is complete (the attacker's pass returned no result; mutation runs, full suites and CI have no result for this state); later still: a review by reading is complete with nine points, one of them a defect of 11.2.0 that part 1 had not found, the mutation runs ended with 38 of 39 caught, and the corrections after the review have no independent read; its part 1 ran on Windows and `net10.0` with one probe on Linux; CodeQL is the only scanner; macOS runs only by hand, and not on `17ebb19`; no outside review; seven findings and three points of the review of the hybrid fix deferred; the low findings of 2027-01-01 not started | Decide where the records live; accept the record or return it; decide on its open findings; review the changes after `17ebb19`, first of all the fixes ([GAPS.md](GAPS.md), item G-II-3, sub-point j) |
| II (4) Disclosure of fixed vulnerabilities | partly met | [07-vulnerability-handling.md](07-vulnerability-handling.md), section 6 | Not used, although 11.2.0 is on nuget.org since 2026-12-22: no advisory is published (read on 2027-01-01) | Publish the advisories for HEIM-2026-001 and HEIM-2026-002; decide on the others |
| II (5) Coordinated disclosure policy | partly met | `SECURITY.md`; [07-vulnerability-handling.md](07-vulnerability-handling.md), section 8; private reporting enabled | No report handled under it; wording not reviewed by a lawyer (on the default branch since 2026-12-22; corrected on 2027-01-01) | A first report or a rehearsal |
| II (6) Contact address | partly met | Private reporting form and e-mail address in `SECURITY.md`; the form is linked from `README.md` | No report has arrived; the mailbox was not tested (on the default branch since 2026-12-22; corrected on 2027-01-01) | Test both contacts |
| II (7) Secure distribution of updates | partly met | Trusted Publishing, provenance, checksums ([evidence/README.md](evidence/README.md)); release 11.2.0 checked on 2027-01-01 | No author signature; the check was made once, by this folder (one real release was made with the pipeline; corrected on 2027-01-01) | Repeat the check at each release; decide on an author signature |
| II (8) Updates free of charge, with advisory messages | partly met | `SECURITY.md`; MIT licence; `CHANGELOG.md` and package release notes for 11.2.0 (commit `7b4204e`) | No advisory; the fixes of 2027-01-01 are not released; no update for 10.x (the fixes of 2026 are released since 2026-12-22; corrected on 2027-01-01) | Publish advisories; release 11.3.0 |

Every gap, with a proposed fix, an effort, a priority and who acts, is an
item in [GAPS.md](GAPS.md). Each file states in plain words what is not
known, not decided or not checked. The marker for open items of the owner
is no longer used (owner's decision of 2026-12-22), and this file no longer
lists such items.
