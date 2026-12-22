# 03 Annex I mapping

Task T7 of [CRA-TASK.md](CRA-TASK.md). One row for each requirement of Annex I
of Regulation (EU) 2024/2847: Part I (properties of the product) and Part II
(vulnerability handling). Each row has a status and either evidence or a gap.

How to read this file:

- It is a voluntary record. The owner decided on 2026-12-22 that the publisher
  is not treated as the manufacturer today
  ([01-scope-and-role.md](01-scope-and-role.md), sections 4.9 and 7). The rows
  say how far the product and its process are from each requirement; they do
  not say that a duty applies today.
- No row, and no sum of rows, is a statement that the product meets the
  regulation. Of the 22 requirements, 2 have the status "met", 16 "partly
  met", 1 "not met" and 3 "not applicable".
- Requirements are named by their number and a short neutral label. The
  wording of the legal text is not reproduced.
- The state described is the source at commit `6a63d81` on branch `cra-file`
  (package version 11.2.0, not released), and the versions on nuget.org where
  a row says so.

| Status | Meaning in this file |
| --- | --- |
| met | Evidence exists for the whole requirement, and no gap is known. |
| partly met | Evidence exists for a part. The gap column says what is missing. A process that is written down but was never used counts as "partly met" at most. |
| not met | No evidence, or evidence of the contrary. |
| not applicable | The requirement does not fit this kind of product. The reason is given; it needs the owner's confirmation (Art. 13(4)). |

Evidence is a file, a test, a workflow run or an artefact. Workflow runs named
below: run 51134245184 ("CRA evidence", commit `5a57d93`, artefacts
`sbom-11.2.0-evidence.11`, `vulnerability-scan-11.2.0-evidence.11`,
`test-report-11.2.0-evidence.11`, `package-11.2.0-evidence.11`); run
51131762766 ("Tests", commit `94d273c`, artefact `code-coverage-report`); run
51097220172 (dry run of the release workflow, build provenance verified).
Artefacts of a run are kept for 90 days; see
[evidence/README.md](evidence/README.md), section 2. Risk identifiers such as
P2-3 refer to [02-risk-assessment.md](02-risk-assessment.md), section 6.

## Part I: properties of the product

| Point | Short label | Status | Evidence | Gap |
| --- | --- | --- | --- | --- |
| (1) | Security appropriate to the risks | partly met | [02-risk-assessment.md](02-risk-assessment.md): 64 threat rows, each with a treatment linked to code or tests. `docs/hardening-plan.md`, stages 1 and 2, done on this branch. Rules for changes in `AGENTS.md` ("Conventions and invariants"). Test suite: 612 tests (`net10.0`) and 625 (`net11.0`) pass on commit `6a63d81`. | The ratings are not confirmed by the owner. One residual risk is High (C-1) and 21 are Medium. No independent review and no cryptographic review of the constructions. The released versions predate the hardening. |
| (2)(a) | No known exploitable vulnerabilities at release | not met | For the next version: the fixes of HEIM-2026-001 and HEIM-2026-002 with their tests are on this branch ([registers/vulnerabilities.md](registers/vulnerabilities.md)); the dependency scan of run 51134245184 reports no vulnerable package. | The versions on nuget.org (11.1.0, 10.0.2 and earlier) contain the known weaknesses of the two register entries; no fixed version is released, and the 10.x line has no fix at all. The entries are not scored, so it is not established which of them is exploitable. 19 code scanning alerts on `master` are not assessed. |
| (2)(b) | Secure by default configuration | partly met | Defaults in [00-inventory.md](00-inventory.md), section 4.2: PBKDF2 with 600 000 iterations, Argon2id, no network access, no time-stamp. `ValidationOptions_Should_BeSafeByDefault` in `Tests/PdfSigning/HostileInputTests.cs` pins the validation defaults: weak algorithms and unsuitable certificates rejected, certificate downloads off, no unsigned data after the last signature. | PDF validation by default checks integrity and signer binding only; certificate chain and revocation need an opt-in (P2-3, P2-4). The PBKDF2 lower bound on verification is 1 000 iterations (P6-2). "Reset to the original state" does not apply: the library keeps no configuration. |
| (2)(c) | Vulnerabilities can be addressed by security updates | partly met | A fix is a new package version on nuget.org; the release workflow is `.github/workflows/publish-nuget.yml`. Supported lines and their end dates are in `SECURITY.md` and [09-support-period.md](09-support-period.md). | No release has been made with this workflow. The 10.x line has no version with the fixes of HEIM-2026-002. Automatic installation and notification by the product do not apply: a library is updated by the integrator's build. |
| (2)(d) | Protection from unauthorised access | not applicable | Reason: the library has no users, sessions, accounts or interface of its own ([00-inventory.md](00-inventory.md), sections 4.1 and 4.3); access control belongs to the application. | TODO(owner): confirm. |
| (2)(e) | Confidentiality of data | partly met | Authenticated encryption behind interfaces with two implementations each, pinned by known-answer tests and `*_Compare_ShouldWork` tests (`Tests/Cryptography/`); keys only in buffers that are zeroed on dispose (`Sources/Main/SafeByteArray.cs`, `Tests/SafeMemoryTests.cs`); random numbers from the operating system (`Sources/Main/Randomization/DefaultRandom.cs`). | No associated data in the AEAD interfaces (P8-3). `MlKemEnvelopedCms` is not authenticated; this is now stated on the class (P16-1). Context binding of the hybrid key derivation (P15-2). No known-answer vectors for ML-KEM, ML-DSA, SLH-DSA, Argon2id and HPKE. Copies of keys outside the library's buffers (B4-1). |
| (2)(f) | Integrity of data, commands, programs and configuration | partly met | Tag checks and tamper tests for every cipher (P8-1, P9-1, P10-1); signature verification tests (P13-1); the document policy of the PDF validator and its tests (P2-2, P3-1 to P3-3). For the package itself: build provenance and checksums, verified in dry run 51097220172 ([evidence/README.md](evidence/README.md), section 4). | Changes made by a later signed revision of a PDF are not evaluated (P2-2). The default of validation says nothing about who signed (P2-3). The package has no author signature, and the `publish` and `release` jobs have not run. |
| (2)(g) | Data minimisation | met | The library stores no data and has no telemetry: the only network code is the time-stamp client (`Sources/Main/PdfSigning/AbstractTimestampClient.cs` and its two subclasses), which sends the digest of the signature value and nothing else (P4-4); the only code that creates files is the PDF signer (`Sources/Main/PdfSigning/AbstractPdfSigner.cs`), for a spool file and the output. A search of `Sources/Main` for logging and tracing calls finds none. | None known. |
| (2)(h) | Availability; resilience against denial of service | partly met | Fixed limits for PDF parsing (`Sources/Main/PdfSigning/PdfLimits.cs`) with tests, including two damage tests with a time bound (P1-1, P2-1); bounds on password records (P6-1); size and time limits for time-stamp responses (P4-1); a length limit for e-mail addresses (P7-2). | `Validate(Stream)` has no size limit, and validation holds the document in memory (P2-1). No hostile-input tests for keys and signatures (P12-1, P13-2). No fuzz harness. |
| (2)(i) | No negative impact on the availability of other services | met | The library opens no listening interface ([00-inventory.md](00-inventory.md), section 4.1). Outbound traffic is one request for each time-stamp, only when the caller configures a client, and whatever certificate chain building does, which is off by default and has downloads disabled by default (B2-1; `ValidationOptions_Should_BeSafeByDefault`). | None known with the defaults. When the integrator turns on online revocation or downloads, the addresses come from the validated document; see B2-1. |
| (2)(j) | Limited attack surface | partly met | No listening interface; network features off by default; no `unsafe` code (`Sources/Main/Main.csproj`); experimental runtime interfaces are marked `[Experimental]`; inputs from outside are listed and assessed ([00-inventory.md](00-inventory.md), section 5; [02-risk-assessment.md](02-risk-assessment.md)). | The PDF parser is hand-written and has no fuzz harness (queued in `docs/hardening-plan.md`). The time-stamp client accepts plain `http` (P4-3). |
| (2)(k) | Reduced impact of an incident | partly met | Key buffers are zeroed after use (B4-1); the validator fails closed (`catch` blocks in `AbstractPdfSignatureValidator.cs`, P3-4); fixed resource limits (P1-1); each envelope uses a fresh ephemeral key (P15-2). | A managed library cannot isolate itself from the application. Without associated data and a versioned format, the library gives no help to separate contexts under one key (P8-3). |
| (2)(l) | Recording and monitoring of security events | not applicable | Reason: the library has no log and no long-running activity. It reports each result and each error to the caller (`PdfSignatureInfo.Errors`, exceptions), and the application decides what to record. | TODO(owner): confirm. |
| (2)(m) | Secure removal of data and settings | not applicable | Reason: the library keeps no data and no settings. Its temporary files are deleted after use (B3-1). | TODO(owner): confirm. |

## Part II: vulnerability handling

| Point | Short label | Status | Evidence | Gap |
| --- | --- | --- | --- | --- |
| (1) | Identify and document vulnerabilities and components; SBOM | partly met | [registers/vulnerabilities.md](registers/vulnerabilities.md) (2 entries). CycloneDX SBOM for each target framework, with transitive dependencies, from `.github/workflows/cra-evidence.yml` (artefact `sbom-11.2.0-evidence.11` of run 51134245184). Components in [00-inventory.md](00-inventory.md), section 3. | No SBOM exists for a released version: no release was made with the pipeline. The SBOM does not list the .NET runtime or the build tools. The two register entries are not scored. 19 code scanning alerts are not assessed. |
| (2) | Remediate without delay; security updates apart from feature updates | partly met | Process with time targets in [07-vulnerability-handling.md](07-vulnerability-handling.md), sections 3 to 5. The fixes for both register entries are written and tested on this branch. | The fixes, found on 2026-12-20, are not released. No fix exists for the 10.x line. The time targets have never been measured. Version 11.2.0 also carries changes that are not security fixes, so the "apart from feature updates" part is not shown. |
| (3) | Effective and regular tests and reviews | partly met | Tests on every push and pull request on Linux and Windows (`.github/workflows/build.yml`; run 51134245158 on commit `5a57d93`); CodeQL default setup; known-answer, cross-implementation and hostile-input tests ([00-inventory.md](00-inventory.md), section 6.2); line coverage 90.5 % and branch coverage 82 % in the report of run 51131762766; the review of 2026-12-20 (`docs/hardening-plan.md`); review roles for changes in `.claude/agents/`. | The macOS job is switched off. No fuzz harness and no vectors from NIST ACVP. No review by a party outside the project. No fixed interval for reviews is defined. The open alerts are not reviewed. |
| (4) | Public disclosure of fixed vulnerabilities | partly met | The steps are written down in [07-vulnerability-handling.md](07-vulnerability-handling.md), section 6. | Never used: no advisory is published, because no fixed version is released. The two findings were described on public branches before a fix was available. |
| (5) | Coordinated vulnerability disclosure policy in place and enforced | partly met | The policy: [07-vulnerability-handling.md](07-vulnerability-handling.md), section 8, and `SECURITY.md`. Private vulnerability reporting is enabled on the repository (`gh api repos/DevOnBike/Security/private-vulnerability-reporting` returns `"enabled":true`). | `SECURITY.md` is on this branch only; the default branch has none, so the "Security" tab of the repository does not show the policy yet. No report has been handled under it. Its wording was not reviewed by a lawyer. |
| (6) | Sharing of information on vulnerabilities; contact address | partly met | The contact is the private reporting form of GitHub, linked from `SECURITY.md`, `README.md` and the readme inside the package. Reports to the maintainers of a component: [07-vulnerability-handling.md](07-vulnerability-handling.md), section 4. | No e-mail address or second contact is published. The files are on this branch only. |
| (7) | Secure distribution of updates | partly met | Updates are packages on nuget.org. The release workflow uses NuGet Trusted Publishing (no stored key) and adds a build provenance attestation and checksums; a dry run verified the attestation (run 51097220172; [evidence/README.md](evidence/README.md), section 4). | No real release has been made with the workflow. The package has no author signature. "Automatic" distribution does not apply to a library. |
| (8) | Updates without delay, free of charge, with advisory messages | partly met | `SECURITY.md` states that security fixes are released free of charge as new versions; the licence is MIT; the advisory step is in [07-vulnerability-handling.md](07-vulnerability-handling.md), section 6. | No advisory message exists yet. The fixes of the two register entries are not released, and the 10.x line has none. |

## What changes a status

| Action | Rows it affects |
| --- | --- |
| Release 11.2.0 from the default branch and check the release against [evidence/README.md](evidence/README.md), section 6 | Part I (2)(a), (2)(c), (2)(f); Part II (1), (2), (7) |
| Score the two register entries and publish advisories | Part I (2)(a); Part II (1), (4), (8) |
| Decide on the 10.x line: a fixed version, or the end of its support | Part I (2)(a), (2)(c); Part II (2), (8) |
| Merge to the default branch (`SECURITY.md` becomes visible) and publish an e-mail contact | Part II (5), (6) |
| Review the 19 open code scanning alerts | Part I (2)(a); Part II (1), (3) |
| Confirm the ratings of the risk assessment and decide on its open rows | Part I (1), (2)(b) |
| Confirm the three "not applicable" rows | Part I (2)(d), (2)(l), (2)(m) |
| The queued product work of `docs/hardening-plan.md` and of [02-risk-assessment.md](02-risk-assessment.md), section 8 | Part I (2)(e), (2)(f), (2)(h), (2)(j), (2)(k); Part II (3) |

The owner's actions, one for each row, are in the status table of
[README.md](README.md).

## Limits

- The statuses are a judgement made from the files, the tests and the workflow
  runs named above. Nobody outside the project has checked them.
- The workflow artefacts named as evidence expire 90 days after their run.
  Lasting evidence starts with the first release ([evidence/README.md](evidence/README.md)).
- Part II describes a process that has not handled a report from outside.
