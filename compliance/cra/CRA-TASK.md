# CRA evidence folder ("CRA file") for this repository

Save this file in the repository as `compliance/cra/CRA-TASK.md`.

## Parameters

- Language of all documents: English
- Manufacturer: none today. Owner's decision of 2026-12-22: the publisher is
  not treated as the manufacturer; the name, the city and the contact that
  the owner gave are in `01-scope-and-role.md`, section 7
- Regulation: (EU) 2024/2847, Cyber Resilience Act (CRA). Use the official text
  as the only source for requirements:
  https://eur-lex.europa.eu/eli/reg/2024/2847/oj

## Goal

Make this repository able to show, on request, the documents and evidence a
software manufacturer needs under the CRA, and make the release pipeline produce
that evidence automatically for every release.

This work creates documentation, templates and CI. It does not fix product code.

## Hard rules

1. Never state or imply that the product "is CRA compliant". Give a status per
   requirement: met / partly met / not met / not applicable, each with evidence
   or a gap.
2. Do not invent facts. Company data, dates, the support period, test results
   and decisions you cannot verify in the repo become
   `TODO(owner): <question>`.
   Owner's decision of 2026-12-22: the marker `TODO(owner)` is no longer
   used. A fact that cannot be verified is stated in plain words as not
   known, not decided or not checked; GAPS.md lists the open work and who
   acts.
3. Evidence must be real: a file path, a line of code, a workflow run or a
   generated artefact. No evidence means "not met".
4. Do not quote legal text from memory. Refer to requirements by article or
   annex number and a short neutral label.
5. Do not change product behaviour, licence, public API or versioning. Do not
   add secrets. Do not publish packages.

## How to work

- Read this whole file first. The hard rules apply to every task.
- Do exactly one task per session: the first unchecked one in the list below.
  When its "Done when" is met, tick it, commit, and stop.
- If a task is blocked, write the reason under it and stop.
- Work in branch `cra-file`, one commit per task, one pull request. Never push
  to the default branch.
- Use the CI system that is already in the repository.

## Target layout

```text
SECURITY.md
compliance/cra/
  CRA-TASK.md                              this file
  README.md                                index and status table
  00-inventory.md
  01-scope-and-role.md
  02-risk-assessment.md
  03-annex-I-mapping.md
  04-technical-documentation.md
  05-user-information.md
  06-eu-declaration-of-conformity.DRAFT.md
  07-vulnerability-handling.md
  08-reporting-procedure.md
  09-support-period.md
  GAPS.md
  registers/vulnerabilities.md
  evidence/README.md
```

## Tasks

- [x] **T1 Inventory** -> `00-inventory.md`
  - List what is released (packages, binaries, container images) and by which
    workflow.
  - List the build, test and release pipeline, with every third-party action
    and whether it is pinned to a commit.
  - List direct and transitive dependencies and how they are updated.
  - List network interfaces, the default configuration and authentication.
  - List every place where the product parses data from outside (files,
    network, user input).
  - List existing security material (SECURITY.md, tests, static analysis,
    advisories).
  - Done when: every item above is listed with a file path.

- [x] **T2 Evidence pipeline, part 1** (needs T1)
  - Add a manual-trigger workflow that builds the product and runs the tests.
  - Generate an SBOM in CycloneDX JSON, including transitive dependencies.
  - Scan dependencies for known vulnerabilities and save the report.
  - Save the test report.
  - Done when: a manual run is green and uploads the SBOM, the scan report and
    the test report as artefacts.
  - Result: `.github/workflows/cra-evidence.yml`. Run 51092399973 (2026-12-22,
    pull request #9) is green and uploaded `sbom-11.1.0` (CycloneDX 1.7 JSON,
    16 components for `net10.0`, 7 for `net11.0`), `vulnerability-scan-11.1.0`
    (no vulnerable packages) and `test-report-11.1.0` (464 and 475 tests, 0
    failed).
  - Open point: that run was started by the pull request, not by hand. GitHub
    offers the manual trigger only for workflows on the default branch, so the
    owner chose to add a `pull_request` trigger for now. Repeat the run with
    "Run workflow" after the merge; "Finished when" below still needs it.
  - Decided by the owner on 2026-12-22: a known vulnerability in a dependency
    of the released library stops a release run. Other runs, and findings in
    test or benchmark dependencies, only report (job summary and a warning).

- [x] **T3 Evidence pipeline, part 2** (needs T2)
  - Generate build provenance for each released artefact.
  - On every release, attach the SBOM, scan report, test report and provenance
    to the release as assets.
  - Pin third-party actions to commit SHAs.
  - Set least-privilege token permissions in every workflow.
  - Add automated dependency updates.
  - Write `evidence/README.md`: where to find the evidence for any version.
  - Done when: a manual run produces provenance, and no unpinned action and no
    workflow without explicit permissions remain.
  - Result:
    - Provenance: `.github/workflows/publish-nuget.yml`, job `provenance`
      (`actions/attest`). Run 51097220172 (2026-12-22, started by hand from
      branch `cra-file` with "publish" unticked) is green and produced a
      signed SLSA provenance for `DevOnBike.Heimdall.11.2.0-dryrun.14.nupkg`
      (SHA-256 `b90e36c0...8f82`). `gh attestation verify` accepts it, online
      and with the saved bundle, and names the workflow and the branch. The
      same run produced the SBOMs (CycloneDX 1.7; 14 components for
      `net10.0`, 7 for `net11.0`), the scan report (no vulnerable packages)
      and the test report (604 and 615 tests, 0 failed). It published
      nothing: nuget.org still lists 11.1.0 as the newest version and the
      repository has no release or tag (true for that run; for the state
      after 2026-12-22 see the note of 2027-01-01 under T9).
    - Release assets: job `release` of the same workflow creates the GitHub
      release `v<version>` with the package, its SHA-256, the provenance, the
      SBOMs, the scan report and the test report.
    - Pinning: every `uses:` in `.github/workflows/` names a commit SHA with
      the version in a comment (`grep -rn "uses:" .github/workflows`); the only
      exception is the call of the local file `cra-evidence.yml`.
    - Permissions: all four workflow files declare `permissions`.
      `build.yml` and `cra-evidence.yml`: `contents: read`.
      `publish-nuget.yml`: none at the top; per job `contents: read` (build),
      `id-token: write` + `attestations: write` (provenance), `id-token: write`
      (push), `contents: write` (release). `devskim.yml`: none at the top; its
      job keeps `actions: read`, `contents: read`, `security-events: write`.
    - Dependency updates: `.github/dependabot.yml` (NuGet and GitHub Actions,
      weekly). Build tools are pinned in `.config/dotnet-tools.json`, which the
      NuGet updates cover.
    - `evidence/README.md` is written.
  - Open points:
    - The jobs `publish` and `release` have not run. They need a real release
      from the default branch. Check the first release against
      `evidence/README.md`, section 6. (They ran on 2026-12-22, and the
      check was made on 2027-01-01: note of 2027-01-01 under T9.)
    - Dependabot reads its configuration from the default branch only. GitHub
      accepted the file (check `.github/dependabot.yml` on pull request #9), but
      no update pull request exists yet. Watch the first ones: the Microsoft
      packages have one version per target framework in
      `Directory.Packages.props`, and it is not verified how Dependabot
      handles that.
    - `devskim.yml` is pinned but could not be run: GitHub disabled the
      workflow for inactivity (see `00-inventory.md`, section 2.4). Removed on
      the owner's decision of 2026-12-22.
    - The macOS job of `build.yml` was switched off on 2026-12-22 (`if: false`)
      because the hosted macOS runners did not pick it up.
    - `codecov/codecov-action` stays on its 4.x line, pinned. Newer majors
      exist; Dependabot will propose them.
    - The default permission of the repository token is still `write`
      (`00-inventory.md`, section 2.3). The workflows now override it; changing
      the setting is the owner's action.
      Note of 2026-12-22: set to `read` that day on the owner's instruction,
      with branch protection on `master`; read back with `gh api`.
  - Changes to the release procedure, confirmed by the owner on 2026-12-22:
    - Publishing is refused outside the default branch. Before, the workflow
      could publish from any branch.
    - Each release creates a git tag and a GitHub release named `v<version>`.

- [x] **T4 Vulnerability handling** (needs T1)
  - `07-vulnerability-handling.md`: intake, triage, fix, release, advisory, and
    the coordinated disclosure policy.
  - Create or update root `SECURITY.md` to match.
  - `registers/vulnerabilities.md`: columns id, date reported, source, affected
    versions, severity, decision, fix version, advisory link.
  - `08-reporting-procedure.md`: steps and templates for Art. 14 notifications,
    with roles and deadlines taken from the regulation.
  - `09-support-period.md`: how the support period is determined; the value is
    left open for the owner.
  - Done when: a reporter can find the contact and the policy from the repo
    front page, and the reporting procedure names roles, steps and deadlines
    with article references.
  - Result:
    - `07-vulnerability-handling.md` (process and, in section 8, the
      coordinated disclosure policy), root `SECURITY.md`,
      `registers/vulnerabilities.md`, `08-reporting-procedure.md`,
      `09-support-period.md`.
    - Path for a reporter: `README.md`, section "Security" -> `SECURITY.md`
      -> the GitHub private reporting form (enabled, checked 2026-12-22) and
      the policy in `07-vulnerability-handling.md`, section 8.
    - `08-reporting-procedure.md` names the roles (section 2), the steps
      (section 4) and the deadlines with their paragraphs of Art. 14
      (section 3), with templates for each notification (section 5).
    - Article references were checked against the official text (Publications
      Office of the EU, CELEX 32024R2847, read 2026-12-22).
    - The register starts with two rows for the findings of the internal
      review of 2026-12-20, which are fixed on this branch for 11.2.0.
  - Open points:
    - GitHub shows `SECURITY.md` under the "Security" tab only for the default
      branch, so the front-page path works after the merge.
    - The roles are named as roles, not as persons, and the only contact is
      the GitHub form. See the open items in the four files: person and
      deputy, e-mail contact, Member State and notification end-point, time
      targets, disclosure deadline, safe-harbour statement, support period.
    - Neither the handling process nor the reporting procedure has been
      rehearsed.
  - Owner's decisions of 2026-12-22, written into the files after T5: role
    named without a person, no deputy; time targets (3 and 10 working days;
    7, 30 and 90 days by severity); disclosure at the latest after 90 days; a
    good-faith statement; no reward; deprecation on nuget.org; Member State
    Poland; microenterprise; copies of notifications in a private repository;
    support period of five years for each major line, lines 10.x and 11.x.
    Still open: the e-mail address to publish, the legal name and address,
    the CSIRT end-point and account, and a 10.x release with the fixes of
    HEIM-2026-002.
  - Note of 2026-12-22, second round of the owner's answers: an e-mail
    contact is published; the publisher's name and city are given (the full
    postal address is open); the 10.x line is not supported, so no 10.x
    release is planned and the support period covers 11.x only.

- [x] **T5 Scope and role** -> `01-scope-and-role.md` (needs T1)
  - Is this a product with digital elements? Is the owner the manufacturer?
    Which category applies (default, important, critical), and why?
  - Done when: the reasoning covers all three questions and the decision is
    left open for the owner.
  - Result:
    - `01-scope-and-role.md` covers the three questions in sections 3, 4 and
      5 and leaves each decision open for the owner (section 7).
    - Sources read on 2026-12-22 from the Publications Office of the EU: the
      regulation (CELEX 32024R2847), Commission Implementing Regulation (EU)
      2025/2392 on the categories of Annexes III and IV (CELEX 32025R2392),
      and the Commission guidance C/2026/6013 (CELEX 52026XC06013, not
      binding).
    - Question 1: a software component with a data connection; no exclusion
      of Art. 2 found. It is in scope only if made available on the market.
    - Question 2: the owner develops the library and publishes it under the
      owner's name, but the repository shows no monetisation, so on those
      facts the library is not placed on the market. This differs from the
      working assumption of this folder ("manufacturer", owner, 2026-12-22).
      The guidance reads optional paid support as not sufficient on its own.
    - Question 3: default category; the closest categories (Annex III,
      class I, points 1, 3 and 9) do not describe the core functionality.
  - Open points:
    - The answer to question 2 needs facts outside the repository: natural or
      legal person, and whether and how the library is or will be monetised.
    - If the owner is not a manufacturer, the folder is a voluntary record:
      T7 to T9 must say so, and T8 needs a decision on the declaration draft
      first (`01-scope-and-role.md`, section 4.5).
    - `08-reporting-procedure.md`, section 1, now states that the procedure
      is needed only if the owner is a manufacturer.
    - Not checked: national law, delegated acts under Art. 2(5), 7(3) and 8,
      and the Commission's frequently asked questions of 3 December 2025.
  - Note of 2026-12-22, second round of the owner's answers: the publisher
    is a sole proprietorship, a natural person and not a legal person
    (owner's statement, not verified). The steward role does not fit as
    things stand; legal advice on that reading is open.

- [x] **T6 Risk assessment** -> `02-risk-assessment.md` (needs T1)
  - Assets, trust boundaries, threats per boundary (STRIDE), a risk table
    (likelihood, impact) and the treatment. (Art. 13)
  - Done when: every trust boundary from T1 has threats, a risk rating and a
    treatment, each linked to code or configuration.
  - Result:
    - `02-risk-assessment.md`, made from commit `94d273c`: intended purpose
      and conditions of use, 11 assets, actors and assumptions, the
      boundaries P1 to P17 of T1 and nine more (B1 to B9: network, files,
      memory, random numbers, components, pipeline, repository,
      distribution), and 64 threat rows with STRIDE letters, likelihood,
      impact, risk, treatment with evidence and residual risk.
    - Residual risk: one High (C-1: the versions on nuget.org lack the fixes
      of HEIM-2026-001 and HEIM-2026-002), 21 Medium, the others Low; one row
      not rated (C-2: 19 code scanning alerts not assessed).
    - Section 9 says for each point of Annex I, Part I, (2)(a) to (m) whether
      it applies (Art. 13(3)); the status of each point is left to T7.
    - Every path and every test named in the file was checked to exist.
  - Open points:
    - The ratings are a proposal; the owner has not confirmed them or decided
      on the open rows of section 8 of the file.
    - Three points of Annex I are marked "not applicable" ((2)(d), (l), (m));
      not confirmed by the owner at that time.
    - New findings that are product work and need the owner's go-ahead:
      `MlKemEnvelopedCms` does not select a content encryption algorithm and
      has no tamper test (P16-1); three ChaCha20 classes have no explicit
      length check (P8-2); the validator's default checks integrity only
      (P2-3); `Validate(Stream)` has no size limit (P2-1).
    - Not done: a cryptographic review of the constructions, and a check of
      how the third-party decoders treat hostile keys and CMS structures.
    - The rows P7 and P17 of `00-inventory.md`, section 5, describe `master`
      and are out of date for this branch; `02-risk-assessment.md`, section 5,
      says what changed.
  - Note of 2026-12-22, second round of the owner's answers: the three "not
    applicable" points are confirmed; B4-1, B8-2 and P4-3 are accepted; the
    ratings are still not confirmed. For P2-3 and P2-1, chain validation by
    default and a document size limit are in commit `49fa812` for 11.2.0
    (not released at that time; released on 2026-12-22). Tests for hostile
    keys and signatures were added
    (`Tests/Pqc/HostileKeyAndSignatureTests.cs`); their nine open findings
    are in `02-risk-assessment.md`, section 6.24.

- [x] **T7 Annex I mapping** -> `03-annex-I-mapping.md` and `README.md`
  (needs T2-T6)
  - One row per requirement of Annex I, Part I and Part II.
  - `README.md`: index of the folder and a status table (requirement, status,
    evidence, gap, owner action).
  - Done when: every requirement has a row with a status and either evidence or
    a gap.
  - Result:
    - `03-annex-I-mapping.md`: 22 rows (Part I (1), (2)(a) to (m); Part II (1)
      to (8)), state of commit `6a63d81`. 2 met ((2)(g), (2)(i)), 16 partly
      met, 1 not met ((2)(a)), 3 not applicable ((2)(d), (l), (m)).
    - `README.md`: index of the folder and the status table with the owner's
      action for each row.
    - A script checked that both files give the same status for each row and
      that every link and every path in them exists.
  - Open points:
    - (2)(a) stays "not met" until 11.2.0 is released, the 10.x line is
      decided and the two register entries are scored.
    - `SECURITY.md` is not on the default branch, so Part II (5) and (6)
      cannot be more than "partly met" before the merge. (It is on the
      default branch since 2026-12-22: note of 2027-01-01 under T9. The two
      rows stay "partly met" for their other gaps.)
    - The three "not applicable" rows need the owner's confirmation.
    - The workflow artefacts named as evidence expire after 90 days; lasting
      evidence starts with the first release.
    - Product changes made between T6 and T7, outside the task (owner's
      instruction "fix"): length check in three ChaCha20 classes;
      `MlKemEnvelopedCms` sets its algorithm explicitly and documents that it
      is not authenticated. `02-risk-assessment.md`, rows P8-2 and P16-1.
  - Note of 2026-12-22, second round of the owner's answers: the 10.x line
    is decided (not supported); the three "not applicable" rows are
    confirmed; an e-mail contact is published. Counts now: 1 met ((2)(g)),
    17 partly met, 1 not met, 3 not applicable. (2)(i) went from "met" to
    "partly met"; the reason is in its row of `03-annex-I-mapping.md`.

- [x] **T8 Documentation set** (needs T4-T7)
  - `04-technical-documentation.md`: skeleton following Annex VII, linking the
    other files; include how documents and evidence are retained for the period
    required by Art. 13.
  - `05-user-information.md`: the items of Annex II, including the contact
    point and the end of the support period.
  - `06-eu-declaration-of-conformity.DRAFT.md`: template following Annex V,
    marked DRAFT, unsigned.
  - Done when: each Annex VII, Annex II and Annex V item is present and links
    to its source file or is marked as open.
  - Result:
    - `04-technical-documentation.md`: the 13 items of Annex VII, each with
      its place in the repository and what is missing (2 present, 9 present
      in part, 1 missing: the declaration, 1 not applicable: hardware
      illustrations). Section 3: the periods of Art. 13(9), 13(13), 13(18)
      and 31(2), and where the documents and the evidence are kept today.
    - `05-user-information.md`: items 1 to 9 of Annex II, with 8(a) to 8(f);
      the contact point (item 2) and the end of the support period (item 7);
      17 conditions of use (item 5), each linked to its risk row.
    - `06-eu-declaration-of-conformity.DRAFT.md`: the 8 items of Annex V and
      the signature block, as an empty template. Items 3 and 5 hold no
      statement.
    - The readme inside the package links to `05-user-information.md`.
    - The annex texts were read in the official text of the regulation.
  - Open points:
    - Open at that time: legal name, postal address, e-mail address; a second
      copy of the repository and of the release assets outside GitHub, and
      who keeps the material for 10 years; who may sign for the company;
      whether another language is needed; whether harmonised standards and
      the simplified format of Art. 33(5) are published.
    - Five conditions of use are stated only in the folder, not in the
      documentation comments or readme files (item 5 of the user
      information). To add them there is a change of product files and was
      not done.
    - The links from the package to the default branch work only after the
      merge.
    - Not checked: the retention rules of nuget.org.
  - Note of 2026-12-22, second round of the owner's answers: decided are
    the name, the city and the e-mail address, the signer and keeper (the
    owner of the business), the language (English only) and the form of the
    second copy (a mirror, not set up). Open: the full postal address,
    harmonised standards and the simplified format. The five conditions of
    use are now also in the documentation comments and in `README.md`
    (commit `49fa812`; not released at that time, released in 11.2.0 on
    2026-12-22).

- [x] **T9 Gap list and final check** -> `GAPS.md` (needs T7, T8)
  - Every "partly met" or "not met" row becomes an item: what is missing, why
    it matters, proposed fix, effort (S/M/L), priority. Do not fix the gaps.
  - Done when: every such row has a gap item; no document claims compliance;
    all links resolve; all open items for the owner are listed at the end of
    `README.md`; the pull request description lists what was created,
    assumptions made, TODOs for the owner and anything that could not be
    verified.
  - Result (2026-12-22, state of commit `0153e95` plus this commit):
    - `GAPS.md`: 26 items. 18 are the rows of `03-annex-I-mapping.md` with
      the status "partly met" (17) or "not met" (1), one item for each row.
      8 are gaps outside Annex I: the nine findings of the key and signature
      tests, the 19 code scanning alerts, repository settings, Annex VII,
      Annex II, Annex V, Art. 14 readiness, the role of the publisher. Each
      item has: what is missing, why it matters, proposed fix, effort,
      priority, who acts. No gap was fixed by this task.
    - The end of `README.md` listed every open item for the owner at that
      time (41 lines in 11 files).
    - Final check by script: 18 of 18 rows have exactly one item; `03` and
      `README.md` agree on 22 rows; no broken link in 16 files; the only
      cited paths that do not exist are the two removed workflows that
      `00-inventory.md` names as removed; the claim patterns match only
      negations, the task file and the empty template of the declaration.
    - Before this task, the owner's decisions of the second round of
      2026-12-22 were written into the documents (dated notes under T4 to
      T8).
  - Open points:
    - The condition of "Finished when" for a manual pipeline run is met by
      runs on the branch (51146982080: SBOM, scan report, test report;
      51097220172: provenance, dry run). No run on the default branch and no
      release exists yet.
    - Effort and priority in `GAPS.md` are estimates; the owner has not
      confirmed them, nor the risk ratings.
  - Note of 2026-12-22, after the result above: the owner decided to fix the
    findings of the key and signature tests from medium upward in this pull
    request and to defer the minor ones. K-1 and K-4 are fixed in commits
    `886797c` and `d00ce82`, with tests and an independent review; seven
    findings and three points of that review are deferred and listed in
    `docs/hardening-plan.md`, with six points from the comment audit.
    `GAPS.md` still has 26 items; the list at the end of `README.md` now
    has 40 lines (39 since the repository settings were set the same day).
  - Note of 2026-12-22, later: on the owner's decision the marker is no
    longer used (rule 2) and the list at the end of `README.md` is removed.
    The documents state open points in plain words; `GAPS.md` says who acts.
  - Note of 2027-01-01. Several results and open points above say that the
    branch is not merged and that 11.2.0 is not released. They were true
    when they were written. Read on 2027-01-01:
    - Pull request #9 was merged into `master` on 2026-12-22 as one commit,
      `7a10fc7`. `SECURITY.md`, `CHANGELOG.md`, this folder and
      `.github/dependabot.yml` are on the default branch since then (T3,
      T4, T7, T8).
    - Run 51174842972 of the workflow "nuget.org" was started by hand on
      `master` at that commit the same day. All five jobs ended with
      success, the jobs `publish` and `release` among them (open point of
      T3). nuget.org lists 11.2.0, and the release and tag `v11.2.0` exist,
      with the package, its SHA-256, the provenance, the SBOMs, the scan
      report and the test report. The release was checked on 2027-01-01
      against `evidence/README.md`, sections 3 and 6.
    - For "Finished when": that run is a manual run on the default branch
      that produced a CycloneDX SBOM, a scan report, a test report and
      provenance. The workflow "CRA evidence" itself has no run that was
      started by hand (`gh run list --workflow cra-evidence.yml`); the
      release run calls it as its first job (open point of T2).
    - Dependabot has opened pull requests since the merge (#10 to #13: a
      build tool and an action). None concerns the Microsoft packages, so
      the open point of T3 on per-framework versions is not answered.
    - The 4 code scanning alerts that waited for the merge are closed.
    - Not done: the deprecation of the 10.x versions on nuget.org and the
      advisories for HEIM-2026-001 and HEIM-2026-002 (T4, T7). Row (2)(a)
      of `03-annex-I-mapping.md` stays "not met" (T7): see the next point.
    - A review of the released 11.2.0 on 2027-01-01 gave one finding graded
      high and seven graded medium. The register has three new rows,
      HEIM-2027-001 to HEIM-2027-003, and `GAPS.md` has a new item, G-H
      (27 items). Their fixes are product work made outside the tasks of
      this file, on the owner's instruction as the main session relayed it;
      on 2027-01-01 they are in the working tree of branch `cra-file` for
      11.3.0 (pull request #14) and are not committed, not merged and not
      released.
    - The documents were corrected on 2027-01-01. Each correction is dated
      in its file.

## Finished when

- All nine tasks are ticked.
- A manual pipeline run is green and produces a valid CycloneDX SBOM, a scan
  report, a test report and provenance.
- Every row of the status table has a status and either evidence or a gap.
- No document claims compliance.
