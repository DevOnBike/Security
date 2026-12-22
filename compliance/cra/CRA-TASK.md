# CRA evidence folder ("CRA file") for this repository

Save this file in the repository as `compliance/cra/CRA-TASK.md`.

## Parameters

- Language of all documents: English
- Manufacturer: TODO(owner): legal name, address, contact e-mail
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
  - TODO(owner): Should a known vulnerability fail the run? Today the scan
    only reports (job summary and a warning).

- [ ] **T3 Evidence pipeline, part 2** (needs T2)
  - Generate build provenance for each released artefact.
  - On every release, attach the SBOM, scan report, test report and provenance
    to the release as assets.
  - Pin third-party actions to commit SHAs.
  - Set least-privilege token permissions in every workflow.
  - Add automated dependency updates.
  - Write `evidence/README.md`: where to find the evidence for any version.
  - Done when: a manual run produces provenance, and no unpinned action and no
    workflow without explicit permissions remain.

- [ ] **T4 Vulnerability handling** (needs T1)
  - `07-vulnerability-handling.md`: intake, triage, fix, release, advisory, and
    the coordinated disclosure policy.
  - Create or update root `SECURITY.md` to match.
  - `registers/vulnerabilities.md`: columns id, date reported, source, affected
    versions, severity, decision, fix version, advisory link.
  - `08-reporting-procedure.md`: steps and templates for Art. 14 notifications,
    with roles and deadlines taken from the regulation.
  - `09-support-period.md`: how the support period is determined; the value is
    `TODO(owner)`.
  - Done when: a reporter can find the contact and the policy from the repo
    front page, and the reporting procedure names roles, steps and deadlines
    with article references.

- [ ] **T5 Scope and role** -> `01-scope-and-role.md` (needs T1)
  - Is this a product with digital elements? Is the owner the manufacturer?
    Which category applies (default, important, critical), and why?
  - Done when: the reasoning covers all three questions and the decision is
    left as `TODO(owner)`.

- [ ] **T6 Risk assessment** -> `02-risk-assessment.md` (needs T1)
  - Assets, trust boundaries, threats per boundary (STRIDE), a risk table
    (likelihood, impact) and the treatment. (Art. 13)
  - Done when: every trust boundary from T1 has threats, a risk rating and a
    treatment, each linked to code or configuration.

- [ ] **T7 Annex I mapping** -> `03-annex-I-mapping.md` and `README.md`
  (needs T2-T6)
  - One row per requirement of Annex I, Part I and Part II.
  - `README.md`: index of the folder and a status table (requirement, status,
    evidence, gap, owner action).
  - Done when: every requirement has a row with a status and either evidence or
    a gap.

- [ ] **T8 Documentation set** (needs T4-T7)
  - `04-technical-documentation.md`: skeleton following Annex VII, linking the
    other files; include how documents and evidence are retained for the period
    required by Art. 13.
  - `05-user-information.md`: the items of Annex II, including the contact
    point and the end of the support period.
  - `06-eu-declaration-of-conformity.DRAFT.md`: template following Annex V,
    marked DRAFT, unsigned.
  - Done when: each Annex VII, Annex II and Annex V item is present and links
    to its source file or is `TODO(owner)`.

- [ ] **T9 Gap list and final check** -> `GAPS.md` (needs T7, T8)
  - Every "partly met" or "not met" row becomes an item: what is missing, why
    it matters, proposed fix, effort (S/M/L), priority. Do not fix the gaps.
  - Done when: every such row has a gap item; no document claims compliance;
    all links resolve; all `TODO(owner)` items are listed at the end of
    `README.md`; the pull request description lists what was created,
    assumptions made, TODOs for the owner and anything that could not be
    verified.

## Finished when

- All nine tasks are ticked.
- A manual pipeline run is green and produces a valid CycloneDX SBOM, a scan
  report, a test report and provenance.
- Every row of the status table has a status and either evidence or a gap.
- No document claims compliance.
