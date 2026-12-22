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
  and 7).
- The folder is not complete: task T9 of [CRA-TASK.md](CRA-TASK.md) is open, and many items wait for the owner (`TODO(owner)`).

## Index

| File | Content | Task | State |
| --- | --- | --- | --- |
| [CRA-TASK.md](CRA-TASK.md) | The rules, the nine tasks and their results | | T1 to T8 done |
| [00-inventory.md](00-inventory.md) | What is released, the pipeline, dependencies, network and defaults, inputs from outside, existing security material | T1 | Done; parts describe `master` before this branch |
| [01-scope-and-role.md](01-scope-and-role.md) | Product with digital elements, manufacturer, category; the owner's decisions | T5 | Done; the steward question is open |
| [02-risk-assessment.md](02-risk-assessment.md) | Assets, trust boundaries, threats, ratings, treatment, residual risks | T6 | Done; ratings wait for the owner |
| [03-annex-I-mapping.md](03-annex-I-mapping.md) | One row for each requirement of Annex I, with status, evidence and gap | T7 | Done |
| [04-technical-documentation.md](04-technical-documentation.md) | Skeleton that follows Annex VII: where each item is, what is missing, how documents and evidence are kept | T8 | Done; one item missing, nine in part |
| [05-user-information.md](05-user-information.md) | The items of Annex II: contact, identification, purpose, conditions of use, support, instructions | T8 | Done; name, address and e-mail missing |
| [06-eu-declaration-of-conformity.DRAFT.md](06-eu-declaration-of-conformity.DRAFT.md) | Empty template with the structure of Annex V. Not a declaration | T8 | Done; not issued, not signed |
| [07-vulnerability-handling.md](07-vulnerability-handling.md) | Intake, triage, fix, release, advisory; coordinated disclosure policy | T4 | Done; never used |
| [08-reporting-procedure.md](08-reporting-procedure.md) | Procedure for Art. 14: roles, deadlines, steps, templates | T4 | Done; applies only in the manufacturer or steward role |
| [09-support-period.md](09-support-period.md) | The support period and how it was set | T4 | Done; value set by the owner |
| [registers/vulnerabilities.md](registers/vulnerabilities.md) | One row for each report or finding | T4 | 2 entries, both open |
| [evidence/README.md](evidence/README.md) | Which evidence the pipeline produces, where it is kept, how to check a package | T2, T3 | Done; no release made with the pipeline yet |
| `GAPS.md` | One item for each "partly met" or "not met" row | T9 | Not written |

Related files outside this folder: `SECURITY.md` (how to report a
vulnerability, supported versions), `.github/workflows/cra-evidence.yml` and
`.github/workflows/publish-nuget.yml` (the evidence and release pipeline),
`docs/hardening-plan.md` (the product hardening and what is queued).

## Status against Annex I

Details, the evidence in full and the meaning of each status are in
[03-annex-I-mapping.md](03-annex-I-mapping.md). State: commit `6a63d81` on branch
`cra-file`; version 11.2.0 is not released.

| Status | Requirements |
| --- | --- |
| met | 2 |
| partly met | 16 |
| not met | 1 |
| not applicable (to be confirmed by the owner) | 3 |

### Part I: properties of the product

| Requirement | Status | Evidence | Gap | Owner action |
| --- | --- | --- | --- | --- |
| I (1) Security appropriate to the risks | partly met | [02-risk-assessment.md](02-risk-assessment.md) | Ratings not confirmed; one High and 21 Medium residual risks; no outside review | Confirm the ratings; decide on the open rows of section 8 of that file |
| I (2)(a) No known exploitable vulnerabilities at release | not met | Fixes on this branch; scan of run 51134245184 clean | Released versions lack the fixes of HEIM-2026-001 and HEIM-2026-002; 19 alerts not assessed | Release 11.2.0; decide on 10.x; score the entries; review the alerts |
| I (2)(b) Secure by default configuration | partly met | Defaults in [00-inventory.md](00-inventory.md), section 4.2; `ValidationOptions_Should_BeSafeByDefault` | PDF validation default checks integrity only | Keep and document the default, or change it in a major version |
| I (2)(c) Security updates possible | partly met | `.github/workflows/publish-nuget.yml`; `SECURITY.md` | No release with the pipeline yet; no fixed 10.x version | Release 11.2.0; decide on 10.x |
| I (2)(d) Protection from unauthorised access | not applicable | The library has no users or accounts | | Confirm |
| I (2)(e) Confidentiality | partly met | Ciphers with known-answer and cross-implementation tests; key buffers zeroed | No associated data; missing test vectors; hybrid context binding | Go-ahead for the queued product work |
| I (2)(f) Integrity | partly met | Tamper tests; PDF validator policy; build provenance (dry run 51097220172) | Later PDF revisions not evaluated; no author signature; release jobs never ran | Release 11.2.0 and check it; go-ahead for the queued work |
| I (2)(g) Data minimisation | met | No storage, no telemetry; only a digest goes to a time-stamping authority | None known | None |
| I (2)(h) Availability | partly met | `PdfLimits.cs`, bounds on password records, damage tests | No size limit in `Validate(Stream)`; no fuzz harness | Go-ahead for a size limit and a fuzz harness |
| I (2)(i) No negative impact on other services | met | No listener; outbound traffic off by default | None known with the defaults | None |
| I (2)(j) Limited attack surface | partly met | No listener, no `unsafe` code, network features off by default | Hand-written PDF parser without a fuzz harness; time-stamping over `http` | Decide on `http`; go-ahead for a fuzz harness |
| I (2)(k) Reduced impact of an incident | partly met | Zeroed key buffers, fail-closed validator, fixed limits | No help to separate contexts under one key | Go-ahead for associated data (12.0) |
| I (2)(l) Recording and monitoring | not applicable | The library has no log; it reports to the caller | | Confirm |
| I (2)(m) Secure removal of data and settings | not applicable | The library keeps no data or settings | | Confirm |

### Part II: vulnerability handling

| Requirement | Status | Evidence | Gap | Owner action |
| --- | --- | --- | --- | --- |
| II (1) Vulnerabilities and components documented; SBOM | partly met | [registers/vulnerabilities.md](registers/vulnerabilities.md); SBOM artefact of run 51134245184 | No SBOM for a released version; entries not scored | Release 11.2.0; score the entries |
| II (2) Remediation without delay | partly met | [07-vulnerability-handling.md](07-vulnerability-handling.md), sections 3 to 5; fixes on this branch | Fixes not released; none for 10.x | Release 11.2.0; decide on 10.x |
| II (3) Regular tests and reviews | partly met | CI on Linux and Windows, CodeQL, hostile-input tests, coverage 90.5 % | macOS off; no outside review; no fixed review interval | Decide on a review interval and on an outside review |
| II (4) Disclosure of fixed vulnerabilities | partly met | [07-vulnerability-handling.md](07-vulnerability-handling.md), section 6 | Never used | Publish advisories after 11.2.0 |
| II (5) Coordinated disclosure policy | partly met | `SECURITY.md`; [07-vulnerability-handling.md](07-vulnerability-handling.md), section 8; private reporting enabled | Not on the default branch yet; never used | Merge to the default branch |
| II (6) Contact address | partly met | Private reporting form, linked from `SECURITY.md` and `README.md` | No e-mail address published | Give the e-mail address to publish |
| II (7) Secure distribution of updates | partly met | Trusted Publishing, provenance, checksums ([evidence/README.md](evidence/README.md)) | No real release with the pipeline; no author signature | Release 11.2.0 and check it |
| II (8) Updates free of charge, with advisory messages | partly met | `SECURITY.md`; MIT licence | No advisory yet; fixes not released | Release 11.2.0; publish advisories |

## Open items for the owner

Each open item is marked `TODO(owner)` in the file it belongs to. To list them:

```bash
git grep -n "TODO(owner)" -- compliance SECURITY.md
```

Task T9 will turn the gaps above into items in `GAPS.md` and list every
`TODO(owner)` item at the end of this file.
