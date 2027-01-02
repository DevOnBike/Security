# Records of the security review before a release

One section for each review that
[07-vulnerability-handling.md](../07-vulnerability-handling.md), section 11,
defines: a review before each major and each minor release, in three parts,
with a record (owner's decision of 2026-12-22, for Annex I, Part II,
point (3), of Regulation (EU) 2024/2847).

How to read this file:

- **The owner has not decided where the records live.** The main session
  chose this file, `registers/security-reviews.md`, as a default on
  2027-01-02. The owner can move the records to another file or folder.
- The content of a record follows the proposal of section 11: date, version,
  what was reviewed, the findings and what was done with each. The owner has
  not decided that content either.
- A record says what was reviewed, by whom, with which result, and what was
  not checked. It does not say that a version can be released: that decision
  is the owner's. It makes no statement that the product meets the
  regulation.
- A finding that is not fixed is named by its subject only, with its grade,
  its origin and its state (owner's rule, as the main session relayed it on
  2027-01-02; not verified). Its numbers, its method and its input are not
  in this repository until the fix is released. This is the rule of
  [07-vulnerability-handling.md](../07-vulnerability-handling.md), section 7,
  and of `docs/hardening-plan.md` for the open findings of 2027-01-01.
  Added later on 2027-01-02: findings 1 to 4 of review 1 were fixed that
  day, and the product documents describe them since then (section 1.11).
  This file points to those documents and repeats no number of them.
  Findings 5 and 6 stay named by subject only.
- The grades ("medium", "low") are the grades of the reviewing agent. They
  are not CVSS ratings, and the owner has not approved them.
- Each record ends with a section that says which statements were read for
  the record and which are recorded as another party stated them.
- Never delete a record. Correct it and say so, with the date.

Records in this file:

| # | Date | Version | Commit | State of the version |
| --- | --- | --- | --- | --- |
| 1 | 2027-01-02 | 11.3.0 | `17ebb19` | Not released on 2027-01-02 |

No record exists for 11.2.0, which was released on 2026-12-22 without one,
or for an earlier version
([07-vulnerability-handling.md](../07-vulnerability-handling.md),
section 11).

## Review 1: before 11.3.0 (2027-01-02)

### 1.1 What was reviewed, and by whom

| Item | Content |
| --- | --- |
| Date | 2027-01-02 (the main session's statement). The CI runs named below are of 2027-01-01, 23:03 UTC, the time of the reviewed commit |
| Version | 11.3.0, a minor version (`Sources/Main/Main.csproj` at the reviewed commit). Not released: nuget.org lists 11.2.0 as the newest version on 2027-01-02 |
| Commit reviewed | `17ebb19` on branch `cra-file`; on 2027-01-02 it is the head of pull request #14 |
| Compared with | `origin/master`, commit `7a10fc7`. The tag `v11.2.0` points at that commit, so the base is the released 11.2.0 |
| Not covered | Every change after `17ebb19`. On 2027-01-02 these are commit `e9bacf1` (13 files moved from `Sources/Main` into `Sources/Main/Primitives`, each with 100 % similarity, so no line of code changed; not pushed when this record was written) and changes in the working tree that are not committed: a new namespace for the types of that directory and two new public classes (section 1.10, added later on 2027-01-02), and the fixes of findings 1 to 4 of this review (section 1.11, added later the same day) with the corrections that followed the review of those fixes (section 1.12). Each later change needs a review of its own diff. If the release commit differs in code from `17ebb19`, this record must be extended or the review repeated |
| Who | The maintainer's main agent session, and read-only agents of this project: `.claude/agents/hostile-input-reviewer.md` (part 1) and `.claude/agents/packages-update.md` (part 2). Section 11 names the maintainer; what the maintainer read of the agents' reports is not recorded |
| Outside party | None. No review by a party outside the project is planned (owner's decision of 2026-12-22) |
| Acceptance by the owner | Not recorded |
| Who wrote the record | The compliance agent of this project (`.claude/agents/compliance.md`), on 2027-01-02, from the statements of the main session and from the evidence named in section 1.8 |

### 1.2 Part 1: hostile-input pass

Method, as the main session stated it. One read-only agent read the output
of `git diff origin/master...17ebb19 -- Sources/Main` as one whole: 52 files,
1873 added and 161 removed lines. It ran probes in a copy outside the
repository, on Windows with `net10.0` and Bouncy Castle 2.7.0. One probe,
for ML-KEM, ran in the container `mcr.microsoft.com/dotnet/sdk:11.0-alpine`.
The probes are not in the repository.

Result, in the words of the agent as the main session relayed them: nothing
produced a forged "valid", a crash, an undocumented exception type or an
outbound request.

Six findings. Each is named by its subject only (see the top of this file).
The detailed report is outside the repository, with the main session (its
statement).

Corrected later on 2027-01-02: the last column had one state, "open", for
each finding when the record was written. Findings 1 to 4 were fixed in the
working tree afterwards. The column now holds both states. The subjects are
left as they were written; what each of the four findings was is in
`CHANGELOG.md`, section 11.3.0, "Security", and what was done is in
section 1.11.

| # | Grade | Origin | Subject | State on 2027-01-02 |
| --- | --- | --- | --- | --- |
| 1 | Medium | New on this branch: it comes from the check of the token that this branch added | Bouncy Castle time-stamp client (`Sources/Main/PdfSigning/BouncyCastleTimestampClient.cs`): the processor time that one answer of the time-stamping authority can cost the caller, outside the deadline of the request (`RequestTimeout`) | When the record was written: open, not fixed, no go-ahead for a fix. Later that day: fixed in the working tree, with tests; not committed, not released, and no independent review of the fix is complete (section 1.11). Later still: a review by reading is complete, the fix changed after it, and no attacker's pass exists (section 1.12) |
| 2 | Medium | Present in the released 11.2.0 | Hybrid decryption (`HybridDecryptor`, `PqcEnvelopedCryptoService`): the processor time that one ciphertext from outside can cost the recipient. It is near the deferred point R-5 ([GAPS.md](../GAPS.md), item G-K, sub-point k) and is not the same point: in the words of the agent, the fix proposed for R-5 does not cover it | When the record was written: open. Later that day: fixed in the working tree, with tests; not committed, not released, and no independent review of the fix is complete (section 1.11). Later still: a review by reading is complete, the fix changed after it, and no attacker's pass exists (section 1.12). Register entry HEIM-2027-004 |
| 3 | Medium | Present in the released 11.2.0 | Bouncy Castle PDF signature validator (`Sources/Main/PdfSigning/BouncyCastlePdfSignatureValidator.cs`): the processor time that one signature of a document from outside can cost. The platform validator did not show it in the probe (Windows) | When the record was written: open. Later that day: fixed in the working tree, with tests; not committed, not released, and no independent review of the fix is complete (section 1.11). Later still: a review by reading is complete, the fix changed after it, and no attacker's pass exists (section 1.12). Register entry HEIM-2027-005 |
| 4 | Low | Present in the released 11.2.0 | PDF validation, both validators: the CMS content type of a signature is not a condition (defence in depth). In the words of the agent, the default check of the certificate purpose still refuses certificates of other purposes | When the record was written: open. Later that day: fixed in the working tree, with tests; not committed, not released, and no independent review of the fix is complete (section 1.11). Later still: a review by reading is complete, the fix changed after it, and no attacker's pass exists (section 1.12) |
| 5 | Low | Present in the released 11.2.0 | PDF validation: the two validators gave different verdicts for some damaged files | Open. Not fixed; an entry of `docs/hardening-plan.md`, not started |
| 6 | Low | Known and open before this review | Time-stamp clients: the same reading of a damaged token in both clients (`docs/hardening-plan.md`, section "Findings of the review of the released 11.2.0 (2027-01-01)", entry "Time-stamp clients: the same key-usage check and the same reading of a damaged token in both clients"). The probe confirmed it | Open. Not fixed; the same entry of `docs/hardening-plan.md` as before, not started |

Observed, known before and not counted: two points about
`MlKemEnvelopedCms.Decrypt` that the comment of that class states.

Read or run with nothing found (the agent's list, as relayed):

- the time and the trust of a time stamp, the policy for a token, the
  accepted digests and the accepted key types;
- unusual curves;
- deeply nested ASN.1: refused in less than 50 ms, with no stack overflow;
- about 11,700 damaged time-stamp answers over both clients: only
  `CryptographicException`, and none was slow;
- about 5,500 damaged ML-KEM envelopes, in the container;
- read only, not probed: the bound on the document length, the key floor of
  the streaming AES-GCM classes, the length bound of FF1 and of `EmailFpe`,
  the buffer sizes of `PqcEnvelopedCryptoService.Decrypt`, the code for key
  material, and `ProtectedSecret` with its stores.

Not checked by part 1 (the agent's list, as relayed; two entries are
shortened here to their subject):

- `net11.0` on Windows;
- macOS;
- Linux beyond the ML-KEM probe, so finding 3 was not measured for the
  platform validator with OpenSSL;
- whether finding 3 also exists for the certificate of a time-stamp token in
  the Bouncy Castle validator, and how it adds up over many signature fields
  of one document;
- weak algorithms inside a certificate chain;
- the behaviour of the time-stamp clients on a real connection;
- fields of `KEMRecipientInfo` that the sender chooses, beyond damage of
  single bytes;
- the files of the PDF parser, the signers, and `SecretPages` and
  `UnsafeNativeMethods`, beyond a read (they are unchanged or take no data
  from outside);
- the test suite of the repository: that agent did not run it (for CI on the
  same commit see section 1.5).

### 1.3 Part 2: dependency survey

Made on 2027-01-02 by the agent `packages-update`. Its result, as the main
session relayed it: the survey found nothing in the dependencies that stops
the release.

| Point | Content | Source |
| --- | --- | --- |
| Known vulnerabilities | No pinned package and no transitive package is reported as vulnerable: nuget.org data, GitHub Advisory Database, Dependabot | The agent's statement. Read for this record: the scan report of run 53213419164 (below) and 0 open Dependabot alerts |
| Versions of the runtime dependencies | Each is the newest stable version of its line: `BouncyCastle.Cryptography` 2.7.0; `Microsoft.AspNetCore.DataProtection`, `Microsoft.Extensions.Options` and `System.Security.Cryptography.Pkcs` 10.0.16 for `net10.0` and 11.0.1 for `net11.0` | The agent's statement. Read for this record: `Directory.Packages.props`, and the version lists of nuget.org for the four packages on 2027-01-02 |
| `Microsoft.CodeAnalysis.Analyzers` 4.14.0 | Unlisted on nuget.org. It is used at build time only | The agent's statement; not read for this record |
| `xunit` 2.9.3 | The legacy line of that package. Tests only | The agent's statement; the version is in `Directory.Packages.props` |
| `global.json` | None in the repository, so the SDK version is not pinned there | Read for this record |
| `Microsoft.CodeAnalysis.CSharp` 5.0.0 | Must stay at this version (`AGENTS.md`: not above the compiler of the oldest SDK in use) | `Directory.Packages.props`, `AGENTS.md` |
| Dependabot pull requests | #12 (`codecov/codecov-action`) and #13 (`dotnet-reportgenerator-globaltool`) are open. Neither changes `Directory.Packages.props`: #12 changes `.github/workflows/build.yml`, #13 changes `.config/dotnet-tools.json` | Read for this record with `gh pr list` |

Evidence of the pipeline for the reviewed commit: run 53213419164 of the
workflow "CRA evidence" (`.github/workflows/cra-evidence.yml`; started by
pull request #14 on commit `17ebb19`; ended with success). Read for this
record from its artefacts on 2027-01-02:

- `vulnerability-scan-11.3.0-evidence.36`: `dotnet list package --vulnerable
  --include-transitive` reports no vulnerable package for each of the four
  projects (`Main`, `Tests`, `Analyzers`, `Benchmarks`).
- `package-11.3.0-evidence.36`: the file
  `DevOnBike.Heimdall.11.3.0-evidence.36.nupkg` (SHA-256
  `6c250fc4a090b011ab929f7c93df86f7ea5dd81ac2f78e7924c70454051e799b`).
  Its dependency group for `net10.0`: `BouncyCastle.Cryptography` 2.7.0,
  `Microsoft.AspNetCore.DataProtection` 10.0.16,
  `Microsoft.Extensions.Options` 10.0.16,
  `System.Security.Cryptography.Pkcs` 10.0.16. Its group for `net11.0`:
  `BouncyCastle.Cryptography` 2.7.0, `Microsoft.AspNetCore.DataProtection`
  11.0.1, `System.Security.Cryptography.Pkcs` 11.0.1. The package holds one
  assembly for each target framework (`DevOnBike.Heimdall.dll`) and no
  analyzer assembly.
- `sbom-11.3.0-evidence.36`: two CycloneDX 1.7 files, with 14 components for
  `net10.0` and 7 for `net11.0`.

Seen while these files were read, and not examined: the dependency group for
`net11.0` has no entry for `Microsoft.Extensions.Options`, although
`Sources/Main/Main.csproj` references that package for both target
frameworks and the SBOM for `net11.0` lists it (11.0.1). The cause is not
known, and the package of 11.2.0 was not compared.

The artefacts of a run are kept for 90 days
([evidence/README.md](../evidence/README.md), section 2). The release run of
11.3.0 makes its own scan report; this survey does not replace it.

### 1.4 Part 3: alerts

Read by the main session on 2027-01-02 with `gh api`, and read again for
this record the same day:

| Kind | Open | Read with |
| --- | --- | --- |
| Code scanning, default branch | 0 | `gh api "repos/DevOnBike/Security/code-scanning/alerts?state=open"` |
| Code scanning, pull request #14 | 0 | The same query with `ref=refs/pull/14/head` |
| Dependabot | 0 | `gh api "repos/DevOnBike/Security/dependabot/alerts?state=open"` |
| Secret scanning (enabled, with push protection) | 0 | `gh api "repos/DevOnBike/Security/secret-scanning/alerts?state=open"` |

CodeQL (default setup) analysed commit `17ebb19` on `refs/pull/14/head` for
the languages `csharp` and `actions`; each analysis has 0 results
(`gh api "repos/DevOnBike/Security/code-scanning/analyses?ref=refs/pull/14/head"`).

Limit: DevSkim no longer runs. Its last analysis is of 2026-03-08, on
`master` at commit `d7fb07c`, and the repository has no DevSkim workflow
(removed on the owner's decision of 2026-12-22;
[00-inventory.md](../00-inventory.md), section 2.4). So CodeQL is the only
scanner, and no second scanner reads the two files with `unsafe` code
(`UnsafeNativeMethods.cs` and `SecretPages.cs`, which are new on this
branch). Which of its queries apply to such code was not checked.

### 1.5 Other evidence for the same commit

- Run 53213419193 of the workflow "Tests" (`.github/workflows/build.yml`) on
  commit `17ebb19`: the jobs `linux` and `windows` ended with success; the
  job `mac` was skipped. The totals of that run were not read for this
  record.
- The test reports of run 53213419164 (Linux, artefact
  `test-report-11.3.0-evidence.36`): on `net10.0` 1458 tests, 1457 passed,
  0 failed, 1 not executed
  (`SecretMemoryTests.TheRowsForCompositeMlKem_Should_RunOnThisMachine`); on
  `net11.0` 1495 tests, 1495 passed.
- A known limit of those reports (`AGENTS.md`): the ML-KEM tests of
  `MlKemEnvelopedCms` report "passed" on the CI runners and prove nothing
  there.
- macOS: the job `mac` runs only when the workflow is started by hand. The
  last such run is 53210606333, on the earlier commit `05d9712` (success).
  No run of it exists for `17ebb19`.

### 1.6 What this record does not count

- The reviews of the single diffs that were made during the work on the
  branch. Pull request #14 lists them in its description. The owner has not
  decided whether they count as part 1, and this record does not count
  them.
- The review of the released 11.2.0 of 2027-01-01 (register entries
  HEIM-2027-001 to HEIM-2027-003). It read the base of this branch, after
  the release of 11.2.0, and it is not a record of this file.

### 1.7 What was done with each finding

Nothing was fixed by this review. Where the open work is listed:
[GAPS.md](../GAPS.md), item G-II-3, sub-points a, h and i.

Corrected later on 2027-01-02: the review itself fixed nothing, and that
stays true. After the record the owner gave the instruction to fix findings
1 to 4, and the main session wrote the fixes the same day (section 1.11).
The table below says which finding has a register row and why; that did
not change. The rows HEIM-2027-004 and HEIM-2027-005 now hold the decision
and the state of the fix.

| Finding | Register ([vulnerabilities.md](vulnerabilities.md)) | Reason |
| --- | --- | --- |
| 1 | No row | The code exists only on the branch, in no released version. The process document has no rule for a defect in code that is not released: its steps start from the latest released version ([07-vulnerability-handling.md](../07-vulnerability-handling.md), section 3). A row is due on the day a version that holds the finding is released |
| 2 | HEIM-2027-004, added on 2027-01-02 | Present in a released version. The register has one row for each finding, added on the day it arrives. The row holds the identifier, the dates and the state only |
| 3 | HEIM-2027-005, added on 2027-01-02 | The same |
| 4, 5 | No row | Graded low. The low findings of the review of 2027-01-01 have no row either; whether such findings get one is not decided ([GAPS.md](../GAPS.md), item G-H, sub-point e) |
| 6 | No row | The same. It is an entry of `docs/hardening-plan.md` since 2027-01-01 |

For no finding is it established whether it can be exploited in an
application. No finding was reproduced as a test in the repository. No
private advisory exists on GitHub for any of them (query of 2027-01-02).

Corrected later on 2027-01-02: the working tree now holds tests for
findings 1 to 4 (section 1.11). Findings 5 and 6 have no test. The other
two sentences stand.

### 1.8 Where each statement comes from

Read for this record on 2027-01-02, by the agent that wrote it:

- the commits and their content (`git log`, `git diff`, `git show`): the
  reviewed commit and its version, the base and its tag, the size of the
  diff of `Sources/Main`, the content of commit `e9bacf1`, the changes that
  are not committed;
- pull request #14 (head, description) and the open pull requests #12 and
  #13 with their files;
- the runs 53213419164, 53213419193 and 53210606333 (`gh run view`), and the
  artefacts of run 53213419164 (scan report, package, SBOM files, test
  reports);
- the alerts, the analyses of code scanning and the list of workflows
  (`gh api`, read only);
- `Directory.Packages.props`, the absence of `global.json`, and the version
  lists of nuget.org for the four runtime dependencies and for this package;
- the entries of `docs/hardening-plan.md` and of the files of this folder
  that the record names.

Recorded as the main session stated it, and not verified for this record:

- everything in section 1.2: the method, the platform and the versions of
  the probes, the result in the words of the agent, the six findings with
  their grades, origins and states, what was read or run with nothing found,
  and what was not checked. The report of the agent and its probes were not
  read for this record;
- in section 1.3: the result of the survey in the words of its agent, the
  check against the GitHub Advisory Database, and the notes on
  `Microsoft.CodeAnalysis.Analyzers` and on the line of `xunit`;
- the date of the review, who made it, and that the detailed report exists
  outside the repository;
- the owner's rule on findings that are not fixed.

For sections 1.10 and 1.11, which were added later, the two lists are in
each section.

### 1.9 State at the end of the review

- The review was made before the release of 11.3.0, for commit `17ebb19`.
- Six findings are open. Three have the grade medium. One of the three was
  introduced by this branch (finding 1); the other two are in the released
  11.2.0 (findings 2 and 3).
- Parts 2 and 3 left nothing open: no package is reported as vulnerable, and
  no alert is open.
- The decision to release 11.3.0 with or without the fixes of these findings
  is the owner's. It is not recorded.
- Not decided by the owner: the place of this file, the content of a record,
  the acceptance of this record, and whether the reviews of the single diffs
  count as part 1.
- Added later on 2027-01-02: the branch gained changes that the three parts
  did not read (section 1.10). A release commit that holds them differs in
  code from `17ebb19`.
- Added later still on 2027-01-02, after the review of the fixes
  (section 1.12): a review of the fixes by reading is complete and gave
  nine points. One of them is a defect of the released 11.2.0 in the
  verdict of PDF validation, which part 1 of this review did not find; it
  is register entry HEIM-2027-006 and is fixed in the working tree. The
  corrections for the nine points were not read by an independent party,
  and no attacker's pass of the fixes exists. Five subjects are open and
  not started, each named by subject only (section 1.12).
- Added later on 2027-01-02, after the fixes (section 1.11): the state of
  the second point above changed. Findings 1 to 4, with the three of the
  grade medium among them, are fixed in the working tree; the fixes are not
  committed, not pushed and not released, and no independent review of them
  is complete. Findings 5 and 6, both graded low, are open. One more open
  point came up with the fixes and is named in section 1.11. The other
  points of this list stand: the decision to release is the owner's and is
  not recorded, and the review covered `17ebb19` only.

### 1.10 After the reviewed commit (added on 2027-01-02, after the record)

This section changes no finding of section 1.2. It says what the branch
gained after `17ebb19`, so that the limit "not covered" of section 1.1 has
its content.

State of the branch when this section was written: the head of pull request
#14 and of `origin/cra-file` is still `17ebb19`. Commit `e9bacf1` is local.
Everything else below is in the working tree and is uncommitted on
2027-01-02, so it has no commit identifier.

| Change | Content | State |
| --- | --- | --- |
| Move of 13 files | From `Sources/Main` into `Sources/Main/Primitives`; no line of code changed | Commit `e9bacf1`, not pushed |
| New namespace | Every type of `Sources/Main/Primitives` is in the namespace `DevOnBike.Heimdall.Primitives` (owner's decision of 2027-01-02, as `CHANGELOG.md` and the main session state it). Two of these types, `SafeByteArray` and `SafeByteSpan`, are public in the released 11.2.0 in the namespace `DevOnBike.Heimdall`. Code of a caller that names one of them does not compile with 11.3.0 until it has the new `using`, and an assembly that was compiled against 11.2.0 and uses one of them must be compiled again. That is a breaking source change in a minor version. It is stated in `CHANGELOG.md`, section 11.3.0, first point of "Read before you update", and in `PackageReleaseNotes` of `Sources/Main/Main.csproj`. The other public types of the directory did not exist in 11.2.0 | Uncommitted on 2027-01-02 |
| Two new public classes | `SecretVault` and `SealedSecret` (`Sources/Main/Primitives/SecretVault.cs`, `SealedSecret.cs`; stage 3 of `docs/protected-secret-plan.md`): any number of keys as encrypted records on the ordinary heap (AES-256-GCM; the key and the nonce of each record come from HKDF-SHA-512 over a pre-key of 16 KB and a random salt), with the pre-key in one `ProtectedSecret`. The limits are in the comments of the two classes, in `CHANGELOG.md` and in the new file `Sources/Main/Primitives/README.md`. Tests: `Tests/SecretVaultTests.cs`, `Tests/SecretVaultDumpTests.cs`, and rows named `vault: ...` in `Tests/SecretWipeTests.cs`. By the plan these classes parse no data from outside the process | Uncommitted on 2027-01-02 |

What follows for this record:

- These changes are outside the three parts of the review. Part 1 read the
  diff up to `17ebb19`. Part 3 holds for `17ebb19`: CodeQL has not analysed
  the later state, because it is not pushed. For part 2 the subject did not
  change: `Directory.Packages.props` and `.github/` are the same as at
  `17ebb19`.
- An independent review of the diff of these changes by the reviewer agent
  of this project (`.claude/agents/reviewer.md`) is in progress. Its result
  is not known (the main session's statement).
- If these changes are in the release commit, this record must be extended
  with the result of that review, or the review must be repeated for that
  commit.

In progress or not checked for this state:

- the review named above: in progress, no result;
- a check of the whole library in a program that is compiled ahead of time
  (Native AOT), on the owner's request: in progress, no result (the main
  session's statement). The plan has a result for a program with
  `ProtectedSecret` only, on Linux (`docs/protected-secret-plan.md`, section
  "What was measured").
  Corrected later on 2027-01-02: that check ended; its result and its
  limits are in section 1.11;
- CI: no workflow run exists for this state, because it is not pushed (the
  newest runs of the branch are those of `17ebb19`);
- macOS: no run of the `mac` job after these changes;
- a platform without AES-GCM, which `SecretVault.Create` refuses
  (`docs/protected-secret-plan.md`, section "Stage 3", "Not tested").

Read for this section on 2027-01-02, by the agent that wrote it: the
namespace line of the 15 source files of `Sources/Main/Primitives`; the
namespace and the visibility of `SafeByteArray` and `SafeByteSpan` at
`origin/master`; the public members of the two new classes and the comment
of `SecretVault`; the files of the tests; `CHANGELOG.md`, section 11.3.0;
`PackageReleaseNotes`; `Sources/Main/Primitives/README.md`;
`docs/protected-secret-plan.md`; the head of `origin/cra-file` and the
newest runs of the branch. Against `17ebb19`, `Sources/Main` then had 47
changed files with 57 added and 29 removed lines, and three new files. No
test and no build was run for this section.

Recorded as the main session stated it, and not verified:

- the owner's decision on the namespace, and that it was made in the IDE;
- 31 mutations of the two new classes on Windows with `net11.0`, of which
  29 made a test fail; the plan gives the reason why the other two cannot
  (`docs/protected-secret-plan.md`, section "Stage 3", "Tests");
- the full suite after these changes: on Windows 1523 passed and 1 skipped
  on `net11.0`, and 1485 passed and 2 skipped on `net10.0`; in the container
  `mcr.microsoft.com/dotnet/sdk:11.0-alpine` 1524 passed and none skipped on
  `net11.0`;
- that the review of the diff and the check with a program compiled ahead
  of time are in progress.

### 1.11 The fixes of findings 1 to 4, and the Native AOT check (added later on 2027-01-02)

Corrected later still on 2027-01-02: the table of checks and the part
"Independent review of the fixes" below give the state before the review
of the fixes ended. Section 1.12 holds what came after: the review, its
nine points, the corrections and the checks of the final code. The names
of the tests and the description of the changes below are of the first
form of the fixes; section 1.12 says what changed.

This section is not a part of the review. The review read commit `17ebb19`.
Everything below came after it, as did the changes of section 1.10, and no
part of the review read any of it.

State of the branch when this section was written: the head of pull request
#14 and of `origin/cra-file` is `17ebb19`; the local head is `e9bacf1`. The
fixes are in the working tree and are uncommitted on 2027-01-02, so they
have no commit identifier.

**Decision.** Owner's instruction of 2027-01-02, typed in the main session:
fix findings 1 to 4; then wait for the reviewer, run the mutations and
push. Recorded as the main session relayed it; not verified.

**What the four findings were.** `CHANGELOG.md`, section 11.3.0, "Security",
describes them with the measurements of the main session;
`docs/hardening-plan.md`, section "Findings of the security review before
11.3.0 (2027-01-02)", gives cause and fix; `AGENTS.md` holds the two rules
that follow from them ("A key from outside is read before a library gets
it", "The signature of a document is CMS over `id-data`"). In short:
findings 1, 2 and 3 were processor time that a key chosen by the sender
costs before a signature or a key agreement is checked, and finding 4 was
a missing condition on the content type of a signature.

**What was changed**, read in the working tree for this section:

| Finding | Change | Tests in the working tree |
| --- | --- | --- |
| 1 | `Sources/Main/PdfSigning/BouncyCastleTimestampClient.cs` calls the new class `PublicKeyBounds` for the certificate that the token names, before `token.Validate`. `Sources/Main/PdfSigning/MicrosoftTimestampClient.cs` makes the same check before `ProcessResponse`, so that both clients refuse the same answers. A refused answer is a `CryptographicException` | `Tests/PdfSigning/PdfTimestampTests.cs`: `Client_Should_RefuseAnAnswerWhoseAuthorityKeyCostsMuch_BeforeItVerifiesTheToken` |
| 2 (HEIM-2027-004) | `Sources/Main/PostQuantumCryptography/HybridKeyAgreement.cs`, recipient side of `Agree`: the algorithm identifier of the classical encapsulation is read before the key is decoded, and only the identifier of the recipient's key type is accepted (`id-ecPublicKey` for an EC key, `id-X25519` otherwise). Everything else is a `CryptographicException`, the exception type of before | `Tests/Pqc/HostileKeyAndSignatureTests.cs`: `Decrypt_Should_RefuseAClassicalEncapsulationOfAnotherType_BeforeItIsDecoded` |
| 3 (HEIM-2027-005) | New file `Sources/Main/PdfSigning/PublicKeyBounds.cs`; its limits are constants of `Sources/Main/PdfSigning/PdfLimits.cs` (`MaxRsaKeyBits`, `MaxRsaExponentBits`, `MaxDsaKeyBits`, `MaxDsaSubgroupBits`). `BouncyCastlePdfSignatureValidator` calls it before `signer.Verify` for the signer and before `token.Validate` for the authority of a time stamp. `MicrosoftPdfSignatureValidator` calls it before `CheckSignature` and before `Rfc3161TimestampToken.TryDecode`. A refused key makes the signature invalid with the reason in the result | `Tests/PdfSigning/PublicKeyBoundsTests.cs`; `Tests/PdfSigning/HostileInputTests.cs`: `Validate_Should_RefuseTheKeyOfASigner_BeforeACmsLibraryGetsIt`; `Tests/PdfSigning/PdfTimestampTests.cs`: `Validate_Should_RefuseTheKeyOfATimestampAuthority_BeforeACmsLibraryGetsIt`; the keys come from `Tests/HostileKeys.cs` |
| 4 | `Sources/Main/PdfSigning/AbstractPdfSignatureValidator.cs`, `ContentTypeError`: the content type of the signature must be `id-data`, in the field of the structure (read from the bytes) and in each signed content-type attribute. The rule is in the shared validator, so both validators apply it | `Tests/PdfSigning/HostileInputTests.cs`: `Validate_Should_RefuseASignatureOverAnotherContentTypeThanData` |

**What a caller sees.** Each of the three changes can refuse input that
11.2.0 accepted. `CHANGELOG.md`, section 11.3.0, "Read before you update",
lists them. The key bound is a bound on work and not a judgement of
strength, so `PdfValidationOptions.AllowWeakAlgorithms` does not turn it
off (the comment of `PublicKeyBounds`).

**What stays after the fixes**, as `CHANGELOG.md` and the comment of
`PdfLimits.MaxRsaKeyBits` state it: the largest RSA key that passes costs
the Bouncy Castle classes about half a second for each check (the main
session's measurement of 2027-01-02 with Bouncy Castle 2.7.0). A document
can have many signature fields (`docs/hardening-plan.md`, the same
section).

**Open, by subject only:**

- finding 5, the two validators give different verdicts for some damaged
  files: not started;
- finding 6, the same reading of a damaged token in both time-stamp
  clients: not started;
- a new point that came up with the fixes: the signers and the key
  encapsulation take a public key from their caller and give it to the
  decoder without a check of its type. The review named these places and
  did not run them (the main session's statement). It is an entry of
  `docs/hardening-plan.md`, not started. It has no number in this record
  and no grade.

**Checks of the fixes.** All of this is the state that the main session
stated when this section was written. None of it was verified for this
record, and no build or test was run for this record.

| Check | State |
| --- | --- |
| Build of the solution | 0 warnings, 0 errors |
| Tests of the PDF area and of the post-quantum area, Windows, `net11.0` | 946 passed, 0 failed |
| The full suite on both target frameworks | Not run for this state |
| The full suite in the Linux container | Not run for this state |
| Mutation runs of the fixes (`.claude/skills/mutate/SKILL.md`) | 31 are running; no result. Corrected later still that day: the runs ended, on the final code; section 1.12 has the result |
| CI, CodeQL | No run exists: the state is not pushed |
| macOS | Not run |

**Independent review of the fixes: none is complete.**

- The hostile-input agent of this project
  (`.claude/agents/hostile-input-reviewer.md`), which made part 1, was
  started for the fixes and returned no result. The safeguards of the
  model stopped the session (the main session's statement). So no
  attacker's pass of the fixes exists.
- A narrower review by the agent `.claude/agents/reviewer.md` (correctness,
  regressions, the rules of the repository, the tests) is in progress and
  has no result. It is not an attacker's pass.
  Corrected later still that day: this review is complete; section 1.12
  has its result and what followed.
- So two rules are not met for these fixes when this section is written:
  the rule of `AGENTS.md` for code that reads data from outside ("an
  independent read-only review before it is called done"), and step 5 of
  section 4 of
  [07-vulnerability-handling.md](../07-vulnerability-handling.md). This is
  open work before the release ([GAPS.md](../GAPS.md), item G-II-3,
  sub-point j).
- For the review of the changes of section 1.10, which was in progress
  when that section was written, no result was relayed to this record.

**The Native AOT check** (replaces "in progress" in section 1.10). One
agent session of 2027-01-02 published the library with Native AOT, by
hand. No CI job does this, and the logs of the session are outside the
repository, so the repository holds the statement only: root `README.md`,
section "Native AOT". Recorded from that section and from the main
session; not verified:

- with .NET SDK 11.0.101, for `linux-musl-x64` and `win-x64`, for `net10.0`
  and `net11.0`: no trim warning and no AOT warning for the library and
  its dependencies, with the whole library as a root of the compilation;
- one program with 115 checks (113 on `net10.0`) gave the same output as
  its JIT build;
- not run: macOS, Linux with the GNU C library, Arm64, and the test suite
  itself as an AOT program;
- the program ran on the state of the branch before the four fixes; the
  trim and AOT analyzers ran on the final state and reported nothing;
- `Sources/Main/Main.csproj` does not set `IsAotCompatible` (read for this
  section), so no build checks a later change;
- one limit showed, with and without AOT: with `InvariantGlobalization`
  the text of a visible PDF signature loses each letter that has a mark.

This is a measurement of one day on two systems. It is no statement that
the library supports Native AOT, and the project file makes none.

**What follows for this record.** The release commit of 11.3.0 will differ
from `17ebb19` by the changes of section 1.10 and by these fixes. Part 1
read none of them. The fixes change the code that reads data from
outside, which is the subject of part 1. Whether a review of the later
diffs takes the place of a repeated part 1 is not decided by the owner.

Read for this section on 2027-01-02, by the agent that wrote it:
`PublicKeyBounds.cs`; the new constants of `PdfLimits.cs`; the six places
that call the bound, and what each calls after it; `ContentTypeError` and
its call; the changed lines of `HybridKeyAgreement.cs`; the names of the
new tests; `CHANGELOG.md`, section 11.3.0; the section of
`docs/hardening-plan.md`; the two rules of `AGENTS.md`; root `README.md`,
section "Native AOT"; `Sources/Main/Main.csproj`; the state of the branch
(`git status`, `git log`, `git rev-parse`). The files changed while they
were read (the main session worked at the same time), so the commit can
differ from what is described here.

Recorded as the main session stated it, and not verified: the owner's
instruction; every row of the table of checks; the two reviews and why
the first returned nothing; the measurements; the Native AOT check; that
the review named the places of the new open point and did not run them.

### 1.12 The review of the fixes, and what changed after it (added later still on 2027-01-02)

This section is not a part of the review before the release either. It
records a second review, of the fixes of section 1.11 only, and the changes
that followed it. State of the branch: as in section 1.11; nothing is
committed after `e9bacf1`, so nothing below has a commit identifier.

**Who reviewed, and how** (the main session's statement; not verified):

- The hostile-input agent (`.claude/agents/hostile-input-reviewer.md`) did
  not return a result: the safeguards of the model stopped it. No attacker's
  pass of the fixes exists.
- The agent `.claude/agents/reviewer.md` then reviewed a frozen copy of the
  fixes by reading. It ran `dotnet build Security.sln` (0 warnings, 0
  errors) and two filtered test runs: 946 tests on `net11.0` (the PDF and
  post-quantum areas) and 1136 on `net10.0` (the same areas with the tests
  of the interop boundary and of the analyzers); all passed.
- It gave nine points: one with the label "critical if confirmed" and one
  with the label high, both suspected; three medium; four low. It ran none
  of the suspected ones. Which label belongs to which point was not relayed
  to this record. The report of the agent was not read for this record.

**What was done with each point.** The changes were read in the working
tree for this record; that a test shows a defect is the main session's
statement.

| Point | Subject | What was done | Test in the working tree |
| --- | --- | --- | --- |
| 1 | PDF validation: a signature whose CMS structure carries content of its own. The two validators did not digest the same bytes for it, and each accepted one kind of such a signature that the other refused. Suspected by the reviewer; then shown by a test of the main session. It is in the released 11.2.0, and part 1 of the review before the release did not find it | Fixed: `ContentTypeError` in `Sources/Main/PdfSigning/AbstractPdfSignatureValidator.cs` refuses a signature that carries content. Register entry HEIM-2027-006; described in `CHANGELOG.md`, section 11.3.0, "Security" | `Tests/PdfSigning/HostileInputTests.cs`: `Validate_Should_RefuseASignatureThatCarriesContentOfItsOwn` (two rows) |
| 2 | An EC key that states a curve of its own passed the key bound | Fixed for PDF validation and the time-stamp clients: `PublicKeyBounds` accepts an EC key only when its parameters are one object identifier. The cost of such a key was not measured. Not done for hybrid decryption: open, below | `Tests/PdfSigning/PublicKeyBoundsTests.cs`: `AnEcKey_Should_PassOnlyWhenItNamesItsCurve`; the row "EC with a curve of its own" of `HostileInputTests.CostlyKeyNames`, which the tests of section 1.11 for validators and clients use |
| 3 | The chain engine got keys that the bound refuses | Fixed: `BuildChain` in the shared validator applies the bound to the certificate (the chain is not built) and leaves out each certificate of the document that the bound refuses | `Validate_Should_RefuseTheKeyOfASigner_BeforeACmsLibraryGetsIt` now also runs with the chain check on; `ACertificateOfTheDocument_WhoseKeyTheBoundRefuses_Should_NotChangeAValidSignature`. No test shows that a refused certificate of the document stays out of the engine: the mutation for it was not caught (below) |
| 4 | `CHANGELOG.md` stated the wrong result for the key of a time-stamp authority | Corrected: the time stamp is reported as invalid, so `IsValid` is false while `IntegrityValid` stays true | The test of section 1.11 for the authority key asserts it (the main session's statement) |
| 5 | The first form of the check in `HybridKeyAgreement.Agree` refused a ciphertext for a recipient key under a GOST R 34.10 identifier, which 11.2.0 read. A regression of the fix; it was never committed or released | Fixed: an EC recipient reads `id-ecPublicKey` and the three GOST identifiers | `Tests/Pqc/HybridGostKeyTests.cs` |
| 6 | A signature with signed attributes and no `content-type` attribute passed the content type rule | Fixed: it is refused | `Tests/PdfSigning/HostileInputTests.cs`: `Validate_Should_RefuseSignedAttributesThatNameNoContentType` |
| 7, 8 | Texts: the message for a DSA key, the remarks of `PdfLimits` and of `AllowWeakAlgorithms`, `README.md`, the header of `CHANGELOG.md`, a misplaced comment | Corrected (the main session's statement; the DSA message was read) | None |
| 9 | The two stacks apply the key bound at different points of their checks | Open, by subject only; an entry of `docs/hardening-plan.md` | None |

**Open after this section, by subject only** (`docs/hardening-plan.md`,
section "Findings of the security review before 11.3.0 (2027-01-02)"; none
is started):

- finding 5 and finding 6 of section 1.2;
- the point of section 1.11: a public key that a caller gives to the
  signers and to the key encapsulation;
- hybrid decryption: the parameters of an EC key in the classical
  encapsulation (from point 2);
- point 9 above.

**Checks of the final code** (the main session's statement; not verified,
and nothing was run for this record):

| Check | State |
| --- | --- |
| Build of the solution | 0 warnings, 0 errors |
| Mutation runs, Windows, `net11.0` | 39 tried; 38 made a test fail. Not caught: a certificate of the document that the bound refuses goes to the chain engine |
| Tests of the PDF area and of the post-quantum area, Windows, `net11.0` | Passed, 0 failed. The count is not recorded here |
| The full suite on both target frameworks and in the Linux container | Statement of the main session, after this section was written: on Windows 1595 passed and 1 skipped with `net11.0`, 1557 passed and 2 skipped with `net10.0`, 0 failed; in `mcr.microsoft.com/dotnet/sdk:11.0-alpine` with `net11.0` 1596 passed, 0 skipped. No workflow run and no macOS run exists for this state |
| CI, CodeQL | No run exists: the state is not pushed |
| macOS | Not run |

**What this means for the rules.**

- An independent read-only review of the first form of the fixes exists.
  It is a review by reading of correctness, regressions, the rules of the
  repository and the tests.
- The attacker's pass does not exist. Step 5 of section 4 of
  [07-vulnerability-handling.md](../07-vulnerability-handling.md) names the
  hostile-input agent for code that parses outside data, and
  `docs/hardening-plan.md` says that the review by reading took its place.
  Whether that is enough is not decided by the owner.
- The code changed after the review: the corrections for eight of its nine
  points. No independent party read these corrections. One of them, for
  point 1, changes the verdict of PDF validation.
- Points 1 and 5 were confirmed by tests of the main session after the
  review named them. Point 1 is a defect of the released version that the
  review before the release did not find. So
  the statement of part 1, "nothing produced a forged valid" (section 1.2),
  holds for what part 1 probed, and not for 11.2.0 as a whole.

**For the review of the changes of section 1.10** no result was relayed
to this record.

Read for this section on 2027-01-02, by the agent that wrote it:
`ContentTypeError` and `BuildChain` in `AbstractPdfSignatureValidator.cs`;
the EC rule and the DSA message in `PublicKeyBounds.cs`; the list of
identifiers in `HybridKeyAgreement.cs`; the names of the tests named above
and the body of the two chain tests; `CHANGELOG.md`, section 11.3.0;
`docs/hardening-plan.md`, the section named above; the validators at
`origin/master`, which have no rule on carried content. Recorded as the
main session stated it: everything else in this section.
