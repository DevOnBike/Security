# Evidence: where to find it for any version

Task T3 of [CRA-TASK.md](../CRA-TASK.md). This file says which evidence the
pipeline produces, where it is kept and how to check it. It gives no status
against the regulation; that is the job of `03-annex-I-mapping.md` (T7).

No evidence file is committed to this folder. Evidence is produced by a
workflow run and kept with the release it belongs to, so it cannot drift from
the released package.

## 1. What is produced

| Evidence | File | Produced by |
| --- | --- | --- |
| The released package | `DevOnBike.Heimdall.<version>.nupkg` | `.github/workflows/cra-evidence.yml`, step "Pack" |
| Checksum of the package | `SHA256SUMS.txt` | `.github/workflows/publish-nuget.yml`, job `provenance` |
| Build provenance (SLSA provenance, signed, Sigstore bundle) | `DevOnBike.Heimdall.<version>.provenance.sigstore.json` | `.github/workflows/publish-nuget.yml`, job `provenance` (`actions/attest`) |
| SBOM, CycloneDX JSON, one per target framework, transitive dependencies included | `sbom-net10.0.cdx.json`, `sbom-net11.0.cdx.json` | `.github/workflows/cra-evidence.yml`, step "Generate SBOM" |
| Dependency vulnerability scan | `vulnerable-packages.json`, `vulnerable-packages.txt` | `.github/workflows/cra-evidence.yml`, step "Scan dependencies for known vulnerabilities" |
| Test report (TRX, one file per target framework) | `test-report-<version>.zip` | `.github/workflows/cra-evidence.yml`, step "Test" |

The release workflow calls the evidence workflow, so a release and a check on
a pull request build, test, pack and collect evidence with the same steps.

## 2. Where it is kept

| Place | What | How long |
| --- | --- | --- |
| GitHub release `v<version>` of this repository | All files of section 1, as release assets | As long as the release exists |
| GitHub attestation store of this repository (`https://github.com/DevOnBike/Security/attestations`) and the public Sigstore transparency log | The build provenance | Not controlled by this repository |
| Artefacts of the workflow run (`package-`, `sbom-`, `vulnerability-scan-`, `test-report-`, `provenance-<version>`) | The same files, per run | 90 days (`retention-days` in the workflows) |
| nuget.org | The package | As long as the version is listed |

To find the evidence for a version: open the release `v<version>`. The source
commit of a release is the target of its tag; the package also records it
(`RepositoryCommit`, visible in the `.nuspec` inside the package).

## 3. Versions

| Version | Released | Evidence |
| --- | --- | --- |
| 0.0.1 to 0.0.6, 10.0.0 to 10.0.2, 11.0.0, 11.1.0 | Before this pipeline existed | None. No release, tag, SBOM, scan report, test report or provenance was produced for these versions (`00-inventory.md`, section 1) |
| 11.2.0 | 2026-12-22, through `.github/workflows/publish-nuget.yml` (run 51174842972 on `master`, commit `7a10fc7`) | Release `v11.2.0`, eight assets; checked on 2027-01-01, see below |
| Later versions | Through `.github/workflows/publish-nuget.yml` | Release `v<version>` |

Correction of 2027-01-01. Until that day this file said that no release had
been made with this pipeline. Version 11.2.0 is the first one: released on
2026-12-22. It was checked against this file on 2027-01-01, ten days after
the release. All of the following was read or run that day:

| Check | Result |
| --- | --- |
| Run | Run 51174842972 of the workflow "nuget.org", started by hand on `master` at commit `7a10fc7` on 2026-12-22, 21:30 UTC. All five jobs ended with success: "Release only from the default branch", "Build, test, pack, evidence / evidence", "Build provenance", "Push to nuget.org", "GitHub release with the evidence" (`gh run view 51174842972`) |
| Release | `v11.2.0`, published on 2026-12-22, 21:33 UTC; not a draft, not a pre-release; the tag points at `7a10fc7` (`gh release view v11.2.0`; `git ls-remote --tags origin`) |
| Assets | All files of section 1 are there: `DevOnBike.Heimdall.11.2.0.nupkg`, `SHA256SUMS.txt`, `DevOnBike.Heimdall.11.2.0.provenance.sigstore.json`, `sbom-net10.0.cdx.json`, `sbom-net11.0.cdx.json`, `vulnerable-packages.json`, `vulnerable-packages.txt`, `test-report-11.2.0.zip` |
| Checksum | The SHA-256 of the package asset is `08914b24b65c4bb6115e19ccb0aacda8c5331deab9b335a3d7a29a6ee92244fc`, the value in `SHA256SUMS.txt` |
| Provenance | `gh attestation verify` accepts the package asset with the options of section 4, online and with the bundle from the release. The statement names the workflow `.github/workflows/publish-nuget.yml`, the ref `refs/heads/master`, the commit `7a10fc7` and run 51174842972 |
| Source commit in the package | The `.nuspec` inside the package names commit `7a10fc7a9d3a593a7f41eb466fc06d8456c146f4` |
| SBOM | Both files are CycloneDX 1.7 for `DevOnBike.Heimdall` 11.2.0: 14 components for `net10.0`, 7 for `net11.0` |
| Scan report | No vulnerable package for `Main`, `Tests` and `Benchmarks` (`vulnerable-packages.txt`) |
| Test report | Two TRX files: 1011 tests for `net10.0` and 1035 for `net11.0`, all passed, 0 failed |
| The file on nuget.org | See section 6, first point |

Limits of this check: it was made once, by this folder, with `gh` under the
account of the repository; nobody outside the project repeated it. The TRX
files were read for their totals only.

## 4. How to check a package

Download the package and the provenance from the release, then:

```bash
# 1. The file is the one that was built: compare with SHA256SUMS.txt
sha256sum DevOnBike.Heimdall.<version>.nupkg

# 2. The provenance is genuine and names this repository, the release workflow and the default branch
gh attestation verify DevOnBike.Heimdall.<version>.nupkg \
  --repo DevOnBike/Security \
  --signer-workflow DevOnBike/Security/.github/workflows/publish-nuget.yml \
  --source-ref refs/heads/master

# 3. The same, offline, with the bundle from the release
gh attestation verify DevOnBike.Heimdall.<version>.nupkg \
  --repo DevOnBike/Security \
  --bundle DevOnBike.Heimdall.<version>.provenance.sigstore.json
```

Always pass `--source-ref refs/heads/master`. Dry runs of the release workflow
also produce provenance, from any branch; their packages carry a version
suffix (`-dryrun.<run number>`) and are never published.

## 5. Kinds of run

| Run | Started by | Package version | Publishes |
| --- | --- | --- | --- |
| Release | `nuget.org` workflow, "publish" ticked, default branch only | `<version>` | nuget.org and a GitHub release |
| Dry run | `nuget.org` workflow, "publish" unticked, any branch | `<version>-dryrun.<run number>` | Nothing; produces provenance |
| Evidence check | `CRA evidence` workflow, by hand or by a pull request that changes the pipeline or this folder | `<version>-evidence.<run number>` | Nothing; no provenance |

## 6. Limits and open points

- **The file on nuget.org is expected to differ from the release asset.**
  nuget.org adds its own repository signature to a package it accepts, which
  changes the bytes of the `.nupkg`. The provenance and `SHA256SUMS.txt`
  describe the file as it was pushed, which is the release asset.
  Comparing the two is a step of the release procedure, done at the first
  release ([07-vulnerability-handling.md](../07-vulnerability-handling.md),
  section 5, step 5): download the package from nuget.org, record here
  whether its SHA-256 differs, and if it does, how to compare the two files
  (content of the archive without the signature entry).
  Done on 2027-01-01 for 11.2.0, the first release. The file from nuget.org
  (`https://api.nuget.org/v3-flatcontainer/devonbike.heimdall/11.2.0/devonbike.heimdall.11.2.0.nupkg`)
  has the SHA-256 `275540412f33e182d51d3b8486abf16a65d7734e6619af876deda48e9012d007`
  and 391 975 bytes; the release asset has `08914b24…44fc` and 378 887
  bytes. They differ, as expected. The archive from nuget.org holds 11
  entries and the release asset 10. The one entry that only nuget.org has
  is `.signature.p7s`; the other 10 entries have the same SHA-256 in both
  files. `gh attestation verify` does not accept the file from nuget.org
  (no attestation exists for its digest), so the provenance is checked on
  the release asset, and the file from nuget.org is tied to it by this
  comparison of the entries. How to repeat it: unpack both archives and
  compare every entry except `.signature.p7s`. The signature entry itself
  was not verified for this file.
- **The package is not signed by its author.** Provenance says where and from
  which commit the package was built; it is not a NuGet author signature.
- **The scan gates a release, for the released library only.** Owner's
  decision of 2026-12-22. The scan covers the whole solution and always
  reports. A release run stops when a known vulnerability is in the
  dependencies of `Sources/Main/Main.csproj`; a finding in a test or benchmark
  dependency is reported and does not stop it. Dry runs and evidence checks
  never stop.
- **The gate tests itself on every run.** Commit `9bd64e9` added a self-test
  to the step "Scan dependencies for known vulnerabilities" of
  `.github/workflows/cra-evidence.yml`. It feeds five made-up reports to the
  gate and fails the run when a result differs from the expected one. Run
  51143654610 (commit `9bd64e9`, 2026-12-22) shows all five in the log of
  that step, and so does run 51146982080 (commit `0153e95`):

  | Case | Kind of run | Expected and observed |
  | --- | --- | --- |
  | No finding | Release | Continue |
  | Finding in the released library | Release | Stop |
  | Finding in the released library | Not a release | Continue |
  | Finding in a test dependency only | Release | Continue |
  | Library missing from the report | Release | Cannot evaluate; a real run then fails |

  The decision of the gate (the shell function `gate`) is therefore
  exercised on every run, with made-up reports. Still true: no real release
  has been stopped by the gate. One release was made with this pipeline
  (11.2.0, run 51174842972; correction of 2027-01-01), and its scan reported
  no finding. The scan has not reported a real finding, and the last lines
  of the step, which end a run after the answer "stop", have not run with
  that answer.
- **External validation of signed PDF files is not evidence yet.** Owner's
  decision of 2026-12-22: the pipeline is to validate sample documents with
  independent tools (pyHanko, OpenSSL) and attach the result to each release.
  That step does not exist yet.
- **The SBOM lists NuGet dependencies of the library.** It does not list the
  .NET runtime, the SDK or the build tools.
- **Builds are not checked for reproducibility.** Two runs from the same
  commit are not compared.
- **Evidence of a failed release.** If the push to nuget.org succeeds and the
  release job fails, the evidence stays in the run artefacts for 90 days only.
  Re-run the failed job, or create the release by hand from those artefacts.
