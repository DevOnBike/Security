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
| [00-inventory.md](00-inventory.md) | What is released, the pipeline, dependencies, network and defaults, inputs from outside, existing security material | T1 | Done; parts describe `master` before this branch |
| [01-scope-and-role.md](01-scope-and-role.md) | Product with digital elements, manufacturer, category; the owner's decisions | T5 | Done; the steward role does not fit (the publisher is not a legal person); legal advice is open |
| [02-risk-assessment.md](02-risk-assessment.md) | Assets, trust boundaries, threats, ratings, treatment, residual risks | T6 | Done; ratings not confirmed by the owner |
| [03-annex-I-mapping.md](03-annex-I-mapping.md) | One row for each requirement of Annex I, with status, evidence and gap | T7 | Done |
| [04-technical-documentation.md](04-technical-documentation.md) | Skeleton that follows Annex VII: where each item is, what is missing, how documents and evidence are kept | T8 | Done; one item missing, nine in part |
| [05-user-information.md](05-user-information.md) | The items of Annex II: contact, identification, purpose, conditions of use, support, instructions | T8 | Done; full postal address missing |
| [06-eu-declaration-of-conformity.DRAFT.md](06-eu-declaration-of-conformity.DRAFT.md) | Empty template with the structure of Annex V. Not a declaration | T8 | Done; not issued, not signed |
| [07-vulnerability-handling.md](07-vulnerability-handling.md) | Intake, triage, fix, release, advisory; coordinated disclosure policy | T4 | Done; never used |
| [08-reporting-procedure.md](08-reporting-procedure.md) | Procedure for Art. 14: roles, deadlines, steps, templates | T4 | Done; applies only in the manufacturer or steward role |
| [09-support-period.md](09-support-period.md) | The support period and how it was set | T4 | Done; value set by the owner: 11.x only |
| [registers/vulnerabilities.md](registers/vulnerabilities.md) | One row for each report or finding | T4 | 3 entries, all open; severity of each proposed, not approved; the first two are fixed in the code of 11.2.0 with tests; the third: two findings fixed and tested (not released), seven deferred |
| [evidence/README.md](evidence/README.md) | Which evidence the pipeline produces, where it is kept, how to check a package | T2, T3 | Done; no release made with the pipeline yet |
| [GAPS.md](GAPS.md) | One item for each "partly met" or "not met" row of Annex I, and the gaps outside Annex I; what is missing, proposed fix, effort, priority | T9 | Written; no gap is fixed by it |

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
Version 11.2.0 is not released and has no release date. The go-ahead for the
merge of pull request #9 was given on 2026-12-22 (owner's instruction, as
the main session relayed it); publishing to nuget.org needs its own
go-ahead.

How to find a commit that this folder names: the commit ids (for example
`886797c`) are commits of the branch `cra-file` of pull request #9. The
owner instructed a squash merge of that pull request. After a squash merge
those commits are not ancestors of `master`; they stay reachable through
the pull request (`gh pr view 9 --json commits`, or its "Commits" page).

| Status | Requirements |
| --- | --- |
| met | 1 |
| partly met | 17 |
| not met | 1 |
| not applicable (confirmed by the owner on 2026-12-22; the owner's reading) | 3 |

### Part I: properties of the product

| Requirement | Status | Evidence | Gap | Next step |
| --- | --- | --- | --- | --- |
| I (1) Security appropriate to the risks | partly met | [02-risk-assessment.md](02-risk-assessment.md); 866 and 890 tests pass on commit `0153e95` (runs 51146982144, 51146982080) | Ratings not confirmed; one High and 21 Medium residual risks; of nine findings of the key and signature tests, two fixed, tested and reviewed (commits `886797c`, `d00ce82`) and seven deferred; no outside review, and none planned | Read the assessment and confirm the ratings; decide on the rows of its section 8 that are still open |
| I (2)(a) No known exploitable vulnerabilities at release | not met | Fixes on this branch; scan of run 51146982080 clean; of the 19 alerts read, 15 dismissed on 2026-12-22 | Released versions lack the fixes of HEIM-2026-001 and HEIM-2026-002; 11.2.0 has no date; 10.x gets no fix; severity only proposed; HEIM-2026-003: two findings fixed on this branch and not released, seven findings deferred; 4 code scanning alerts open until after the merge | Release 11.2.0; mark 10.x as deprecated; approval of the proposed severity; decision on an advisory for HEIM-2026-003; close the 4 alerts after the merge |
| I (2)(b) Secure by default configuration | partly met | Defaults in [00-inventory.md](00-inventory.md), section 4.2; `ValidationOptions_Should_BeSafeByDefault`; certificate chain checked by default in 11.2.0 (commit `49fa812`, reviewed) | Revocation not checked by default; broad trust store when no anchors are given; another parameter set accepted by two .NET classes (K-2, deferred); the change is not released | Release 11.2.0; go-ahead for the deferred work on K-2 |
| I (2)(c) Security updates possible | partly met | `.github/workflows/publish-nuget.yml`; `SECURITY.md` | No release with the pipeline yet; only 11.x gets updates, and the API change from 10.x was not checked | Release 11.2.0; mark 10.x as deprecated |
| I (2)(d) Protection from unauthorised access | not applicable | The library has no users or accounts | | None; confirmed on 2026-12-22 |
| I (2)(e) Confidentiality | partly met | Ciphers with known-answer and cross-implementation tests; key buffers zeroed; hostile points refused (`Tests/Pqc/HostileKeyAndSignatureTests.cs`) | No associated data; missing test vectors; hybrid key bound to the encapsulations (K-1; commits `886797c`, `d00ce82`; tested and reviewed), not to the recipient's public keys; earlier ciphertexts still read by default | Go-ahead for the queued and the deferred product work (K-8; binding of the public keys in 12.0) |
| I (2)(f) Integrity | partly met | Tamper tests; PDF validator policy; build provenance (dry run 51097220172) | Later PDF revisions not evaluated; open findings in signature verification (K-2, K-3, K-9, deferred); no author signature; release jobs never ran | Release 11.2.0 and check it; go-ahead for the queued and the deferred work |
| I (2)(g) Data minimisation | met | No storage, no telemetry; only a digest goes to a time-stamping authority | None known | None |
| I (2)(h) Availability | partly met | `PdfLimits.cs`, bounds on password records, damage tests; `MaxDocumentLength` and `MaxChainCertificates` for validation (commit `49fa812`); hostile-input tests for keys and signatures | Validation holds the document in memory and the default limit is 256 MiB; exception types for bad keys and ciphertexts not unified (K-5 to K-7, deferred; K-4 fixed and tested); two points of the review of the hybrid fix deferred (R-4, R-5); no fuzz harness | Go-ahead for a fuzz harness, for streaming validation and for the deferred work |
| I (2)(i) No negative impact on other services | partly met | No listener; time-stamping, certificate downloads and revocation checks off by default | A test observes it since commit `97dc89d` (`Tests/PdfSigning/NoNetworkAccessTests.cs`; passed on Linux and Windows, run 51164738911). Left: macOS not tested; the chain of a time-stamp token not covered | Go-ahead for the time-stamp case; decide on macOS |
| I (2)(j) Limited attack surface | partly met | No listener, no `unsafe` code, network features off by default | Hand-written PDF parser without a fuzz harness; time-stamping over `http` (risk accepted by the owner) | Go-ahead for a fuzz harness |
| I (2)(k) Reduced impact of an incident | partly met | Zeroed key buffers, fail-closed validator, fixed limits | No help to separate contexts under one key | Go-ahead for associated data (12.0) |
| I (2)(l) Recording and monitoring | not applicable | The library has no log; it reports to the caller | | None; confirmed on 2026-12-22 |
| I (2)(m) Secure removal of data and settings | not applicable | The library keeps no data or settings | | None; confirmed on 2026-12-22 |

### Part II: vulnerability handling

| Requirement | Status | Evidence | Gap | Next step |
| --- | --- | --- | --- | --- |
| II (1) Vulnerabilities and components documented; SBOM | partly met | [registers/vulnerabilities.md](registers/vulnerabilities.md); SBOM artefact of run 51146982080 | No SBOM for a released version; severity only proposed; HEIM-2026-003 without a first affected version or a decision on an advisory; 4 code scanning alerts open until after the merge | Release 11.2.0; approval of the proposed severity; decision on an advisory for HEIM-2026-003; close the 4 alerts after the merge |
| II (2) Remediation without delay | partly met | [07-vulnerability-handling.md](07-vulnerability-handling.md), sections 3 to 5; fixes on this branch | Fixes not released; no fix for 10.x, which is not supported | Release 11.2.0 |
| II (3) Regular tests and reviews | partly met | CI on Linux and Windows, CodeQL, hostile-input tests, coverage 90.5 %; review of the validator change; a review before each major and minor release is defined ([07-vulnerability-handling.md](07-vulnerability-handling.md), section 11) | No record of such a review yet; macOS off; no outside review; seven findings and three points of the review of the hybrid fix deferred | Write the first review record with 11.2.0 |
| II (4) Disclosure of fixed vulnerabilities | partly met | [07-vulnerability-handling.md](07-vulnerability-handling.md), section 6 | Never used | Publish advisories after 11.2.0 |
| II (5) Coordinated disclosure policy | partly met | `SECURITY.md`; [07-vulnerability-handling.md](07-vulnerability-handling.md), section 8; private reporting enabled | Not on the default branch yet; never used | Merge to the default branch |
| II (6) Contact address | partly met | Private reporting form and e-mail address in `SECURITY.md`; the form is linked from `README.md` | Not on the default branch yet; never used | Merge to the default branch |
| II (7) Secure distribution of updates | partly met | Trusted Publishing, provenance, checksums ([evidence/README.md](evidence/README.md)) | No real release with the pipeline; no author signature | Release 11.2.0 and check it |
| II (8) Updates free of charge, with advisory messages | partly met | `SECURITY.md`; MIT licence; `CHANGELOG.md` and package release notes for 11.2.0 (commit `7b4204e`) | No advisory yet; fixes not released; no update for 10.x | Release 11.2.0; publish advisories |

Every gap, with a proposed fix, an effort, a priority and who acts, is an
item in [GAPS.md](GAPS.md). Each file states in plain words what is not
known, not decided or not checked. The marker for open items of the owner
is no longer used (owner's decision of 2026-12-22), and this file no longer
lists such items.
