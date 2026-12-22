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
- The folder is not complete: the gaps are listed in [GAPS.md](GAPS.md), and
  many items wait for the owner (`TODO(owner)`; the list is at the end of
  this file).

## Index

| File | Content | Task | State |
| --- | --- | --- | --- |
| [CRA-TASK.md](CRA-TASK.md) | The rules, the nine tasks and their results | | T1 to T9 checked off |
| [00-inventory.md](00-inventory.md) | What is released, the pipeline, dependencies, network and defaults, inputs from outside, existing security material | T1 | Done; parts describe `master` before this branch |
| [01-scope-and-role.md](01-scope-and-role.md) | Product with digital elements, manufacturer, category; the owner's decisions | T5 | Done; the steward role does not fit (the publisher is not a legal person); legal advice is open |
| [02-risk-assessment.md](02-risk-assessment.md) | Assets, trust boundaries, threats, ratings, treatment, residual risks | T6 | Done; ratings wait for the owner |
| [03-annex-I-mapping.md](03-annex-I-mapping.md) | One row for each requirement of Annex I, with status, evidence and gap | T7 | Done |
| [04-technical-documentation.md](04-technical-documentation.md) | Skeleton that follows Annex VII: where each item is, what is missing, how documents and evidence are kept | T8 | Done; one item missing, nine in part |
| [05-user-information.md](05-user-information.md) | The items of Annex II: contact, identification, purpose, conditions of use, support, instructions | T8 | Done; full postal address missing |
| [06-eu-declaration-of-conformity.DRAFT.md](06-eu-declaration-of-conformity.DRAFT.md) | Empty template with the structure of Annex V. Not a declaration | T8 | Done; not issued, not signed |
| [07-vulnerability-handling.md](07-vulnerability-handling.md) | Intake, triage, fix, release, advisory; coordinated disclosure policy | T4 | Done; never used |
| [08-reporting-procedure.md](08-reporting-procedure.md) | Procedure for Art. 14: roles, deadlines, steps, templates | T4 | Done; applies only in the manufacturer or steward role |
| [09-support-period.md](09-support-period.md) | The support period and how it was set | T4 | Done; value set by the owner: 11.x only |
| [registers/vulnerabilities.md](registers/vulnerabilities.md) | One row for each report or finding | T4 | 3 entries, all open; severity of two proposed, not approved; the third: two findings fixed and tested (not released), seven deferred |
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
Version 11.2.0 is not released and has no release date.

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

| Requirement | Status | Evidence | Gap | Owner action |
| --- | --- | --- | --- | --- |
| I (1) Security appropriate to the risks | partly met | [02-risk-assessment.md](02-risk-assessment.md); 866 and 890 tests pass on commit `0153e95` (runs 51146982144, 51146982080) | Ratings not confirmed; one High and 21 Medium residual risks; of nine findings of the key and signature tests, two fixed, tested and reviewed (commits `886797c`, `d00ce82`) and seven deferred; no outside review, and none planned | Read the assessment and confirm the ratings; decide on the rows of its section 8 that are still open |
| I (2)(a) No known exploitable vulnerabilities at release | not met | Fixes on this branch; scan of run 51146982080 clean; the 19 alerts read | Released versions lack the fixes of HEIM-2026-001 and HEIM-2026-002; 11.2.0 has no date; 10.x gets no fix; severity only proposed; HEIM-2026-003: two findings fixed on this branch and not released, seven findings deferred; alert proposal not applied | Release 11.2.0; mark 10.x as deprecated; approve the severity; decide severity and advisory for HEIM-2026-003; apply the alert proposal |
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

| Requirement | Status | Evidence | Gap | Owner action |
| --- | --- | --- | --- | --- |
| II (1) Vulnerabilities and components documented; SBOM | partly met | [registers/vulnerabilities.md](registers/vulnerabilities.md); SBOM artefact of run 51146982080 | No SBOM for a released version; severity only proposed; HEIM-2026-003 without severity, affected versions or advisory decision; of the alert proposal only the fix of `cleanup.ps1` is done, no alert closed | Release 11.2.0; approve the severity; decide severity and advisory for HEIM-2026-003; apply the alert proposal |
| II (2) Remediation without delay | partly met | [07-vulnerability-handling.md](07-vulnerability-handling.md), sections 3 to 5; fixes on this branch | Fixes not released; no fix for 10.x, which is not supported | Release 11.2.0 |
| II (3) Regular tests and reviews | partly met | CI on Linux and Windows, CodeQL, hostile-input tests, coverage 90.5 %; review of the validator change; a review before each major and minor release is defined ([07-vulnerability-handling.md](07-vulnerability-handling.md), section 11) | No record of such a review yet; macOS off; no outside review; seven findings and three points of the review of the hybrid fix deferred | Write the first review record with 11.2.0 |
| II (4) Disclosure of fixed vulnerabilities | partly met | [07-vulnerability-handling.md](07-vulnerability-handling.md), section 6 | Never used | Publish advisories after 11.2.0 |
| II (5) Coordinated disclosure policy | partly met | `SECURITY.md`; [07-vulnerability-handling.md](07-vulnerability-handling.md), section 8; private reporting enabled | Not on the default branch yet; never used | Merge to the default branch |
| II (6) Contact address | partly met | Private reporting form and e-mail address in `SECURITY.md`; the form is linked from `README.md` | Not on the default branch yet; never used | Merge to the default branch |
| II (7) Secure distribution of updates | partly met | Trusted Publishing, provenance, checksums ([evidence/README.md](evidence/README.md)) | No real release with the pipeline; no author signature | Release 11.2.0 and check it |
| II (8) Updates free of charge, with advisory messages | partly met | `SECURITY.md`; MIT licence; `CHANGELOG.md` and package release notes for 11.2.0 (commit `7b4204e`) | No advisory yet; fixes not released; no update for 10.x | Release 11.2.0; publish advisories |

## Open items for the owner

Each open item is marked `TODO(owner)` in the file it belongs to. To list them:

```bash
git grep -n "TODO(owner)" -- compliance SECURITY.md
```

The owner answered a second round of questions on 2026-12-22. The answers are
written into the files as "owner's decision of 2026-12-22"; a statement of
fact that the repository cannot show is marked "owner's statement, not
verified". They closed these items: the legal form, the name and the e-mail
contact of the publisher; who signs and who keeps the documents; the
supported lines (11.x only); the default of PDF validation; time-stamping
over `http` (accepted); the three "not applicable" rows; the residual risks
B4-1 and B8-2 (accepted); the language (English only); the interval of
security reviews; the form of the second copy (a mirror).

What the decisions leave for the owner to do:

- Read [02-risk-assessment.md](02-risk-assessment.md) and confirm or change
  the ratings.
- The go-ahead for the merge was given on 2026-12-22 ("merge the pull
  request with squash into the default branch"; owner's instruction, as the
  main session relayed it). Publishing 11.2.0 to nuget.org still needs its
  own go-ahead; no date is set. At the release: mark the 10.x versions as
  deprecated on nuget.org and publish the two advisories.
- Approve or change the proposed severity in
  [registers/vulnerabilities.md](registers/vulnerabilities.md).
- Apply the rest of the proposal for the 19 code scanning alerts
  ([00-inventory.md](00-inventory.md), section 6.3): the dismissals, and the
  check after the merge. The fix of `cleanup.ps1` is done (commit `03e6006`).
- Done on 2026-12-22 on the owner's instruction: branch protection on
  `master` and the default workflow token permission `read`
  ([00-inventory.md](00-inventory.md), section 2.3). Left to decide: what
  the protection does not do ([GAPS.md](GAPS.md), item G-S, sub-points e to
  g).
- Set up the mirror on a second hosting provider
  ([04-technical-documentation.md](04-technical-documentation.md), section 3).
- Give the full postal address.
- Take legal advice on the role
  ([01-scope-and-role.md](01-scope-and-role.md), section 7).
- Decide the severity, the affected versions and the advisory for
  HEIM-2026-003, and give the go-ahead for each deferred finding of the key
  and signature tests (`docs/hardening-plan.md`, section "Deferred findings
  of the key and signature tests (2026-12-22)").

Every gap, with a proposed fix, an effort and a priority, is an item in
[GAPS.md](GAPS.md).

## All open items for the owner

Made on 2026-12-22 with the command of the section "Open items for the
owner", and made again the same day after the owner's decision on the
findings of the key and signature tests and after the five closing items of
the branch, and after the repository settings were set. The command finds
39 lines with the
marker outside [CRA-TASK.md](CRA-TASK.md) and outside this file: 37 are items
and 2 only name the marker. All 39 are listed below, grouped by file, with
the line number of that day. `SECURITY.md` has none.

Not listed: the 12 lines of [CRA-TASK.md](CRA-TASK.md), which hold the rules
for the marker, the notes of finished tasks and the parameter "Manufacturer"
at its top; and the lines of this file, which only name the marker.
[GAPS.md](GAPS.md) and `docs/hardening-plan.md` do not use the marker; they
say who acts and which work needs the owner's go-ahead.

Several lines ask for the same thing. The full postal address is asked for in
five files, and the alert proposal in three places.

**[00-inventory.md](00-inventory.md)** (3)

- Line 476: Apply the proposal for the 19 open code scanning alerts (section 6.3): dismiss 15 DevSkim alerts; after the merge check the 3 CodeQL alerts and dismiss the alert of `cleanup.ps1` as fixed (the fix is done, commit `03e6006`).
- Line 506: Give the full postal address (section 8, item 1).
- Line 510: Apply the rest of the alert proposal (section 8, item 4; the same action as line 476).

**[01-scope-and-role.md](01-scope-and-role.md)** (7)

- Line 226: Decide whether a declaration makes sense for a product that is not placed on the market; needs legal advice (section 4.5). Written before task T8; the draft template exists now.
- Line 302: Confirm with legal advice the reading for a natural person who publishes under a business name (section 4.9).
- Line 469: Give the full postal address (section 7, row 9).
- Line 475: Confirm with legal advice that the steward role does not fit, and the reading of case A (section 7, "Still open", item 1).
- Line 477: Take legal advice on case B before the paid services start (item 2).
- Line 480: Confirm that an unsigned declaration template is wanted (item 3). Written before task T8; the template exists now.
- Line 485: Tell this folder when the paid offer starts and what it includes (item 4).

**[02-risk-assessment.md](02-risk-assessment.md)** (3)

- Line 18: Confirm or change the ratings; decide on each open risk of section 8.
- Line 590: Approve or change the proposed severity of HEIM-2026-001 and HEIM-2026-002 (section 8, row 1).
- Line 591: Apply the rest of the result of the review of the 19 alerts (section 8, row 2; the same action).

**[04-technical-documentation.md](04-technical-documentation.md)** (5)

- Line 30: Give the full postal address (section 1).
- Line 49: Check whether references of harmonised standards have been published (section 2, item 5).
- Line 119: Set up the mirror: which provider, which account, how it is updated (section 3).
- Line 122: Decide what happens to the material if the business stops before the 10 years end (section 3).
- Line 137: Check whether the simplified format of the technical documentation is published, before the manufacturer role starts.

**[05-user-information.md](05-user-information.md)** (2)

- Line 18: Not an item: the line explains the marker.
- Line 43: Give the full postal address (item 1).

**[06-eu-declaration-of-conformity.DRAFT.md](06-eu-declaration-of-conformity.DRAFT.md)** (6)

- Line 38: Not an item: the line names the marker in a condition.
- Line 39: Have a lawyer read the final text before a declaration is issued.
- Line 51: Number of the declaration, if the publisher numbers its declarations.
- Line 56: Give the full postal address (item 2).
- Line 60: Check harmonised standards again at issue (item 6).
- Line 62: Other additional information at issue (item 8).

**[07-vulnerability-handling.md](07-vulnerability-handling.md)** (2)

- Line 35: Decide which address authorities get for a forwarded report (section 2).
- Line 230: Decide the file or folder that holds the records of the security review before a release (section 11).

**[08-reporting-procedure.md](08-reporting-procedure.md)** (2)

- Line 41: Record the notification end-point and the account, and test the login (section 2).
- Line 210: Decide when to use voluntary reporting (Art. 15).

**[09-support-period.md](09-support-period.md)** (5)

- Line 59: Take advice on the support period before the manufacturer role starts (section 1).
- Line 97: Question 1: how long an application that uses the library is expected to stay in use.
- Line 100: Question 2: support dates of .NET 10 and .NET 11.
- Line 105: Question 3: what the Bouncy Castle project states about support.
- Line 111: Question 5: what supports a period of less than five years, if question 1 gives one.

**[evidence/README.md](evidence/README.md)** (1)

- Line 86: On the first release, compare the SHA-256 of the package from nuget.org with the release asset and record the result (section 6).

**[registers/vulnerabilities.md](registers/vulnerabilities.md)** (3)

- Line 17: Determine the affected versions of HEIM-2026-002.
- Line 18: Decide the severity, the affected versions and the advisory for HEIM-2026-003.
- Line 86: Approve or change the proposed severity of HEIM-2026-001 and HEIM-2026-002.
