# 00 Inventory

Task T1 of [CRA-TASK.md](CRA-TASK.md). This file lists facts only. It gives no
status against the regulation; that is the job of `03-annex-I-mapping.md` (T7).

- **Snapshot:** default branch `master` at commit `85ce898ebcf472b6f2055c17589840c5671e1ce9`.
- **Taken on:** 2026-12-22.
- **How:** reading the files named below, `dotnet list package`, the published
  package's `.nuspec`, and read-only queries of the GitHub repository settings
  (`gh api`). Each query is named next to the fact it supports.
- **Product changes merged into this branch:** on the owner's decision of
  2026-12-22 (one working branch, one pull request) the branches
  `hardening_11_1_1` (former pull request #8) and `hardening_stage2` were
  merged here. They change the PDF parser, the validator, the password hashers
  and `EmailFpe`, and set the version to 11.2.0. Section 5 marks the rows they
  affect; the tables below still describe `master`. Re-check this inventory
  when this branch merges.
- **State on 2027-01-01.** The branch was merged: pull request #9 went into
  `master` on 2026-12-22 as one commit, `7a10fc7`, and version 11.2.0 was
  released from it the same day (section 1.1). The words "on this branch"
  in the list below and in the tables therefore describe what is on
  `master` since that commit, unless an entry is dated 2027. The re-check
  of the whole inventory that the entry above asks for was not made. What
  was read again on 2027-01-01 is marked with that date: section 1.1, the
  row on warnings as errors in section 2.5, one row of section 4.2, two
  rows of section 6.1 and the note under its table, the row ".NET
  analyzers" and the state of the alerts in section 6.3, and point 4 of
  section 8. Every other row still shows the snapshot of `85ce898`. One
  more setting was seen to differ and is corrected in its two rows
  (sections 2.3 and 3.5): `gh api repos/DevOnBike/Security` shows Dependabot
  security updates as enabled, and Dependabot has opened pull requests
  since the merge (#10 to #13).
- **On branch `cra-file` after the merge, not on `master`** (pull request
  #14, open on 2027-01-01):
  - Commit `96e4129` added `Sources/Analyzers` (five compiler rules,
    `HMD001` to `HMD005`) with tests in `Tests/Analyzers`, made the rules
    errors in the build of the library (`WarningsAsErrors` in
    `Sources/Main/Main.csproj`), added the compiler packages
    `Microsoft.CodeAnalysis.CSharp` 5.0.0 and
    `Microsoft.CodeAnalysis.Analyzers` 4.14.0 to `Directory.Packages.props`
    (build-time only), told Dependabot to leave those two alone
    (`.github/dependabot.yml`), and set the version to 11.2.1 (11.3.0 since 2027-01-02). Sections 2.5
    and 6.3 have the detail. Sections 3.4 and 3.5 do not show these
    packages.
  - Added on the same branch on 2027-01-01, in the commit that first
    contains these two files: a sixth compiler rule, `HMD006`
    (`Sources/Analyzers/SecretInOrdinaryArrayAnalyzer.cs`: a new ordinary
    byte array for a value that is a secret by its name), and tests that
    read every secret buffer that the library allocates on the heap after
    each operation (`Tests/SecretWipeTests.cs`, through the internal field
    `SecretBytes.Observer`). No workflow run is cited for them here.
  - Commit `dc8c2ef` holds the fixes for the register entries
    HEIM-2027-001 to HEIM-2027-003
    (`registers/vulnerabilities.md`). They change defaults and limits that
    this file lists: the time-stamp client (section 4.1 and row P4), the
    digests that PDF validation accepts and the trust anchors of time
    stamps (section 4.2 and rows P2, P3, P5), the length bound of FF1 (row
    P7), the key length of the streaming AEAD (row P9), the decryption of
    CMS envelopes (row P16) and the random source of the Bouncy Castle
    based classes (section 4.2). Those rows are to be checked again after
    the merge; they still describe 11.2.0.
  - Commits `05d9712` and `08a391a` added the public class
    `ProtectedSecret` (with `ProtectedSecretOptions`, `SecretProtection` and
    `SecretReader`), which holds a key in pages of the operating system
    between two uses. Commit `e9bacf1` moved it and the other types that
    hold key material, 13 files, into `Sources/Main/Primitives`; no line of
    code changed in that commit.
  - Uncommitted on 2027-01-02 (in the working tree; no commit identifier
    exists): every type of `Sources/Main/Primitives` is in the namespace
    `DevOnBike.Heimdall.Primitives` (owner's decision of 2027-01-02, as
    `CHANGELOG.md` states it). `SafeByteArray` and `SafeByteSpan` are public
    in the released 11.2.0 in the namespace `DevOnBike.Heimdall`
    (`git show origin/master:Sources/Main/SafeByteArray.cs`), so code of a
    caller that names one of them needs `using
    DevOnBike.Heimdall.Primitives;` and a new compile. This is a breaking
    source change in a minor version, 11.3.0. Where it is stated for the
    user: `CHANGELOG.md`, section 11.3.0, first point of "Read before you
    update", and `PackageReleaseNotes` in `Sources/Main/Main.csproj`.
  - Uncommitted on 2027-01-02: two more public classes, `SecretVault` and
    `SealedSecret` (`Sources/Main/Primitives/SecretVault.cs`,
    `SealedSecret.cs`; stage 3 of `docs/protected-secret-plan.md`). A vault
    holds any number of keys as encrypted records on the ordinary heap
    (AES-256-GCM; the key and the nonce of a record come from HKDF-SHA-512
    over a pre-key of 16 KB and a random salt), and the pre-key is in one
    `ProtectedSecret`. Their limits are in the comments of the classes, in
    `CHANGELOG.md` and in the new file `Sources/Main/Primitives/README.md`,
    a user guide for all types that hold key material. Tests:
    `Tests/SecretVaultTests.cs`, `Tests/SecretVaultDumpTests.cs`, and rows
    named `vault: ...` in `Tests/SecretWipeTests.cs`. By the plan the two
    classes parse no data from outside the process, so section 5 has no row
    for them; that was not assessed for this file. Test results, as the main
    session stated them (not verified): on Windows 1523 passed and 1 skipped
    on `net11.0`, 1485 passed and 2 skipped on `net10.0`; 1524 passed on
    `net11.0` in the container `mcr.microsoft.com/dotnet/sdk:11.0-alpine`.
    No workflow run and no macOS run exists for this state: it is not
    pushed. An independent review of the diff is in progress and has no
    result, and so is a check of the whole library in a program that is
    compiled ahead of time (Native AOT)
    ([registers/security-reviews.md](registers/security-reviews.md),
    section 1.10).
    Corrected later on 2027-01-02: the check with Native AOT ended. It was
    made by hand in one agent session, on `linux-musl-x64` and `win-x64`
    with .NET SDK 11.0.101; no workflow of section 2 repeats it, its logs
    are outside the repository, and `Sources/Main/Main.csproj` does not set
    `IsAotCompatible`. What was measured and what was not run is in root
    `README.md`, section "Native AOT"; this file repeats no number of it
    and adds no build setting to section 2.5 for it.
  - Corrected later on 2027-01-02: `ProtectedSecret`,
    `ProtectedSecretOptions` and `SecretReader` are internal (owner's order
    of that day), so a user of 11.3.0 does not see them. The new public
    types are `SecretVault`, `SealedSecret`, `SecretAccess`,
    `SecretVaultOptions` and `SecretProtection`;
    `Tests/PrimitivesPublicApiTests.cs` lists their members. The pre-key
    of the point above is called the master key in the code since then.
    `SecretVault.Create()` refuses a system that cannot keep the master key
    out of a dump of the process (`Tests/SecretVaultOptionsTests.cs`).
  - Added later on 2027-01-02: `ISigner.CreateSignature` with the private
    key as `ISecret`
    (`Sources/Main/Cryptography/Abstractions/ISigner.cs`,
    `Sources/Main/Cryptography/SigningWithSecret.cs`), on the interface and
    on its five implementations. It reads no new kind of input: the bytes of
    the secret are the PKCS#8 structure of row P12. Tests:
    `Tests/Pqc/SigningWithSecretTests.cs` and the rows named `signer ...` in
    `Tests/SecretWipeTests.cs`.
  - Added later on 2027-01-02: `IKeyDecapsulator.Decapsulate` and
    `IHybridDecryptor.Decrypt` with the private keys as `ISecret`
    (`Sources/Main/PostQuantumCryptography/Abstractions/IKeyDecapsulator.cs`,
    `IHybridDecryptor.cs`, `DecapsulationWithSecret.cs`,
    `Sources/Main/Cryptography/PrivateKeyFromSecret.cs`). They read no new
    kind of input: the keys are those of row P12, and the ciphertext is that
    of row P15, read by the same code for both overloads
    (`HybridDecryptor.DecryptCore`). Tests:
    `Tests/Pqc/DecapsulationWithSecretTests.cs`,
    `Tests/Pqc/HybridDecryptionWithSecretsTests.cs` and the rows
    `... with a secret` and `... with two secrets` in
    `Tests/SecretWipeTests.cs`.
  - Added later on 2027-01-02: eleven public exception types in the
    namespace `DevOnBike.Heimdall.Exceptions` (`Sources/Main/Exceptions`,
    owner's order). Each derives from the type of the platform that the
    library raised for that kind of failure before, so a statement in this
    folder that names the earlier type (for example `FormatException` for a
    damaged document) is still true. Code of a user that compares the exact
    type finds another one: `CHANGELOG.md`, section 11.3.0, "Read before you
    update". Tests: `Tests/ExceptionTypesTests.cs`,
    `Tests/Analyzers/ExceptionAnalyzersTests.cs`.
  - What the operating systems give a `ProtectedSecret` (the number of
    secrets that get a memory lock, the swap space, the two kinds of dump on
    Linux, the fault for a read of a closed page) was measured by the main
    session on 2027-01-01 and 2027-01-02. This file repeats no number of
    it: `docs/protected-secret-plan.md`, section "What was measured".
  - The tables of this file do not show these classes: section 4.3 still
    describes the keys as they are handled in 11.2.0. To be checked again
    after the merge.
  - Later on 2027-01-02, uncommitted: the fixes of findings 1 to 4 of the
    security review before 11.3.0
    ([registers/security-reviews.md](registers/security-reviews.md),
    section 1.11; register entries HEIM-2027-004 and HEIM-2027-005). They
    add code that reads data from outside before a library gets it, all of
    it with `System.Formats.Asn1`:
    `Sources/Main/PdfSigning/PublicKeyBounds.cs` (the public key of the
    certificate of a signer and of a time-stamp authority; limits
    `MaxRsaKeyBits` 8192, `MaxRsaExponentBits` 256, `MaxDsaKeyBits` 3072
    and `MaxDsaSubgroupBits` 256 in `Sources/Main/PdfSigning/PdfLimits.cs`,
    and a list of key types), `ContentTypeError` in
    `Sources/Main/PdfSigning/AbstractPdfSignatureValidator.cs` (the content
    type of a signature must be `id-data`), and the recipient side of
    `Agree` in `Sources/Main/PostQuantumCryptography/HybridKeyAgreement.cs`
    (the algorithm identifier of the ephemeral key). The key bounds are not
    an option: `AllowWeakAlgorithms` does not turn them off. Rows to check
    again after the merge: section 4.2 (PDF validation) and section 5, rows
    P3, P4, P5, P12 and P15. The tables below do not show these changes.
    No independent review of the fixes is complete, and no workflow run
    exists for them.
    Corrected later still on 2027-01-02, after a review of these fixes by
    reading ([registers/security-reviews.md](registers/security-reviews.md),
    section 1.12). The code changed after it: `PublicKeyBounds` accepts an
    EC key only when it names its curve; `BuildChain` in
    `AbstractPdfSignatureValidator.cs` applies the bound before the chain
    engine of the operating system gets a certificate (section 5, row P3,
    and the boundary B2 of [02-risk-assessment.md](02-risk-assessment.md));
    `ContentTypeError` also refuses a signature that carries content of
    its own (register entry HEIM-2027-006) and signed attributes without a
    content type; an EC recipient of hybrid decryption reads the ephemeral
    key under `id-ecPublicKey` and under three GOST R 34.10 identifiers.
    A review by reading of the first form is complete; the attacker's pass
    is not made, and the later form was read by no independent party. No
    workflow run exists for it.
- **Changed on this branch after the snapshot** (the tables below still show
  the snapshot):
  - `.github/workflows/cra-evidence.yml` was added (task T2).
  - `.github/workflows/checkmarx-one.yml` was removed on the owner's decision
    of 2026-12-22: there is no Checkmarx account, so the workflow only failed.
  - `Directory.Packages.props` now sets the Microsoft packages per target
    framework (10.0.16 for `net10.0`, 11.0.1 for `net11.0`). A package built
    from this branch declares 10.0.16 in its `net10.0` group, so sections 3.1
    to 3.3 change for `net10.0` once this is released.
  - Task T3 changed the pipeline, so sections 1 and 2 no longer describe this
    branch: `publish-nuget.yml` now produces provenance and a GitHub release
    with the evidence, and publishes from the default branch only; every
    action is pinned and every workflow declares its permissions;
    `.github/dependabot.yml` and `.config/dotnet-tools.json` were added. See
    `CRA-TASK.md`, T3, and `evidence/README.md`.
  - Task T4 added `SECURITY.md`, the vulnerability handling process, the
    reporting procedure, the support period file and the vulnerability
    register, so section 6.1 no longer describes this branch.
  - Task T5 added `01-scope-and-role.md`.
  - Owner's decisions of 2026-12-22, recorded after T5:
    `.github/workflows/devskim.yml` was removed, so the DevSkim rows of
    sections 2 and 6.3 no longer describe this branch; the dependency scan
    now stops a release when it finds a known vulnerability in a dependency
    of the released library (`evidence/README.md`, section 6); time targets,
    the disclosure limit and the support period are set
    (`07-vulnerability-handling.md`, `09-support-period.md`).
  - The macOS job of `.github/workflows/build.yml` does not run for a push or
    a pull request (owner's decision of 2026-12-22: the hosted macOS runners
    did not pick the job up). Since 2027-01-01 it runs when the workflow is
    started by hand (`workflow_dispatch`). For a pull request the tests run
    on Linux and Windows only, so sections 2.1 and 6.2 no longer describe it.
  - `.claude/` was replaced by a smaller set of tooling files written for this
    repository (see `AGENTS.md`, section "Agent tooling"). The files of the
    other project are gone from the tree but remain in the history of `master`.
    Commit `aab1589` added `.claude/output-styles/asd-ste-100.md`, a writing
    style for the assistant.
  - Product changes for 11.2.0, commit `49fa812` (owner's decisions of the
    second round of answers; released in 11.2.0 on 2026-12-22, corrected
    here on 2027-01-01): PDF validation checks the
    certificate chain by default; a document size limit
    `PdfValidationOptions.MaxDocumentLength` exists; chain building takes at
    most `PdfLimits.MaxChainCertificates` embedded certificates. The same
    commit added documentation comments for the conditions of use and the
    section "Conditions of secure use" of `README.md`. Sections 4.1 and 4.2
    show the new defaults next to the `master` values. Independent review of
    the change: done on 2026-12-22 by a reviewer agent of this project
    (`02-risk-assessment.md`, section 12).
  - Commits `fc8e800` and `0153e95` added
    `Tests/Pqc/HostileKeyAndSignatureTests.cs`: tests that record how keys,
    signatures and encapsulations from outside are handled today. No product
    change. Their nine findings are in `02-risk-assessment.md`,
    section 6.24.
  - Commits `886797c` and `d00ce82` fix two of those findings, K-1 and K-4,
    on the owner's decision of 2026-12-22: the key of the hybrid encryption
    classes is bound to both encapsulations, which changes the ciphertext
    format (`05-user-information.md`, item 8(b)), and a bad ephemeral key
    gives `CryptographicException`. Tests: `Tests/Pqc/HybridKeyBindingTests.cs`,
    `Tests/Pqc/PqcEnvelopeExtensionTests.cs`, with earlier ciphertexts in
    `Tests/Pqc/HybridLegacyVectors.cs`. Independent review: done on
    2026-12-22 (`02-risk-assessment.md`, section 6.24). The other seven
    findings are deferred (`docs/hardening-plan.md`).
  - Commit `b0ad808` added documentation comments in 50 files under
    `Sources/Main` (public interfaces, base classes and contract types). The
    commit changes comment lines only.
  - Commit `97dc89d` added `Tests/PdfSigning/NoNetworkAccessTests.cs`: with
    default options PDF validation makes no connection to the addresses that
    a certificate names (section 4.1, row "Outbound: certificate chain
    building").
  - Commit `b6443eb`: `BouncyCastleHkdfKeyDerivationFunction` zeroes its copy
    of the input key material.
  - Commit `03e6006` removed the line `Set-ExecutionPolicy Unrestricted
    -Force` from `cleanup.ps1`, so the rows of sections 6.3 and 7 on that
    script describe `master` only.
  - Commit `7b4204e` added `CHANGELOG.md` and `PackageReleaseNotes` in
    `Sources/Main/Main.csproj`, so the row "Changelog or release notes" of
    section 6.1 no longer describes this branch.
  - Tests on commit `7b4204e`: 1011 pass on `net10.0` and 1035 on `net11.0`
    in a local run on Windows, in Release, and in the Linux and Windows jobs
    of run 51164738911. CI for the commits between `0153e95` and `7b4204e`:
    see the checks of pull request #9.
  - Tests on commit `0153e95`: 866 pass on `net10.0` and 890 on `net11.0`, on
    Linux and on Windows (runs 51146982144 and 51146982080), so the counts of
    section 6.2 no longer describe this branch.
  - Commit `9bd64e9` added a self-test of the release gate to
    `.github/workflows/cra-evidence.yml` (`evidence/README.md`, section 6).
  - The open code scanning alerts were read on 2026-12-22 (section 6.3).

## 1. What is released

| Item | Value | Source |
| --- | --- | --- |
| Product | One .NET class library, `DevOnBike.Heimdall` | `Sources/Main/Main.csproj` |
| Form | NuGet package `DevOnBike.Heimdall` (`.nupkg`), licence MIT | `Sources/Main/Main.csproj` (`PackageId`, `PackageLicenseExpression`), `LICENSE` |
| Target frameworks | `net10.0`, `net11.0` | `Sources/Main/Main.csproj` (`TargetFrameworks`) |
| Version on `master` | 11.1.0 | `Sources/Main/Main.csproj` (`Version`) |
| Registry | nuget.org, versions 0.0.1 to 0.0.6, 10.0.0 to 10.0.2, 11.0.0, 11.1.0 | `https://api.nuget.org/v3-flatcontainer/devonbike.heimdall/index.json` (read 2026-12-22) |
| Release workflow | `nuget.org`, manual trigger only (`workflow_dispatch`), NuGet Trusted Publishing (OIDC) | `.github/workflows/publish-nuget.yml` |
| Last release run | Run 50653132518 on `master`, 2026-12-20, success (published 11.1.0) | `gh run list` |
| Package contents | The assembly per target framework with embedded debug symbols, XML documentation, `README.md`, `logo.png` | `Sources/Main/Main.csproj` (`DebugType`, `GenerateDocumentationFile`, `None Include`) |
| Binaries outside the package | None | `Tests/Tests.csproj` and `Sources/Benchmark/Benchmarks.csproj` set `IsPackable` to `false` |
| Container images | None | No `Dockerfile` or container workflow is tracked (`git ls-files`) |
| GitHub releases and tags | None | `gh release list` and `git tag` return nothing |
| Symbol package, SBOM, provenance, signature | None produced | `.github/workflows/publish-nuget.yml` has no such step |

Notes:

- A release is not tied to a git tag. The link between a published version and
  its source commit is the `RepositoryCommit` property that the workflow passes
  to `dotnet pack` (`.github/workflows/publish-nuget.yml`, step "Pack").
- The release workflow can run from any branch and accepts a free-text version
  input that overrides the version in the project file
  (`.github/workflows/publish-nuget.yml`, `inputs.version`).

### 1.1 State on 2027-01-01

The table above is the snapshot of `85ce898`. Read on 2027-01-01:

| Item | Value | Source |
| --- | --- | --- |
| Version on `master` | 11.2.0, at commit `7a10fc7` (the squash merge of pull request #9, 2026-12-22, 21:27 UTC) | `git show origin/master:Sources/Main/Main.csproj`; `gh pr view 9` |
| Version on branch `cra-file` | 11.3.0 since 2027-01-02 (owner's decision: the branch also holds a new public class, `ProtectedSecret`); 11.2.1 from commit `96e4129` until then; not merged, not released. Added later on 2027-01-02, uncommitted: two more public classes (`SecretVault`, `SealedSecret`) and a new namespace, `DevOnBike.Heimdall.Primitives`, for `SafeByteArray` and `SafeByteSpan`, which is a breaking source change for a caller that names them (the list at the top of this file) | `Sources/Main/Main.csproj` (`Version`); pull request #14 is open |
| Registry | nuget.org, the versions of the snapshot and 11.2.0 (published on 2026-12-22, 21:32 UTC). No version after 11.2.0 (read on 2027-01-01). No version is marked as deprecated | `https://api.nuget.org/v3-flatcontainer/devonbike.heimdall/index.json`; `https://api.nuget.org/v3/registration5-gz-semver2/devonbike.heimdall/index.json` (`published`, `deprecation`) |
| Last release run | Run 51174842972 on `master`, 2026-12-22, success in all five jobs (published 11.2.0) | `gh run view 51174842972` |
| GitHub releases and tags | One: release and tag `v11.2.0`, at commit `7a10fc7`, published on 2026-12-22, 21:33 UTC | `gh release list`; `git ls-remote --tags origin` |
| SBOM, provenance, checksum, scan report, test report | Produced for 11.2.0 and attached to the release; checked on 2027-01-01 | [evidence/README.md](evidence/README.md), section 3 |
| What the published package declares | 11.2.0, `net10.0` group: `BouncyCastle.Cryptography` 2.7.0 and the three Microsoft packages at 10.0.16. `net11.0` group: `BouncyCastle.Cryptography` 2.7.0, `Microsoft.AspNetCore.DataProtection` 11.0.1, `System.Security.Cryptography.Pkcs` 11.0.1. Section 3.2 shows 11.1.0 | The `.nuspec` inside the package asset of release `v11.2.0` |
| Package signature | No author signature. nuget.org adds its repository signature | [evidence/README.md](evidence/README.md), section 6 |

## 2. Build, test and release pipeline

All CI is GitHub Actions. There is no other CI system in the repository.

### 2.1 Workflows

| Workflow file | Name | Trigger | Jobs | Token permissions in the file |
| --- | --- | --- | --- | --- |
| `.github/workflows/build.yml` | Tests | push and pull request to `master` | `linux`, `windows`, `mac`: restore, build (Release), test; Linux also collects coverage and uploads it to Codecov | None declared (see 2.3) |
| `.github/workflows/publish-nuget.yml` | nuget.org | manual | restore, build, test, pack, OIDC login, push to nuget.org | `id-token: write`, `contents: read` for the whole workflow |
| `.github/workflows/devskim.yml` | DevSkim | push and pull request to `master`, weekly schedule | DevSkim scan, SARIF upload | `actions: read`, `contents: read`, `security-events: write` on the job |
| `.github/workflows/checkmarx-one.yml` | Checkmarx Scan | pull request to `master` | Checkmarx One scan, SARIF upload | `contents: read` at the top; job adds `security-events: write`, `actions: read` |
| (no file) | CodeQL | GitHub "default setup" | Languages `actions` and `csharp`, query suite `default` | Managed by GitHub. Source: `gh api repos/DevOnBike/Security/code-scanning/default-setup` |

### 2.2 Third-party actions and pinning

"Pinned" means a full commit SHA. A tag such as `@v4` can be moved by the
action's owner.

| Action | Reference | Pinned to a commit | Used in |
| --- | --- | --- | --- |
| `actions/checkout` | `@v4` | No | `build.yml`, `publish-nuget.yml`, `devskim.yml`, `checkmarx-one.yml` |
| `actions/setup-dotnet` | `@v4` | No | `build.yml`, `publish-nuget.yml` |
| `actions/upload-artifact` | `@v4` | No | `build.yml` |
| `codecov/codecov-action` | `@v4` | No | `build.yml` |
| `NuGet/login` | `@v1` | No | `publish-nuget.yml` |
| `microsoft/DevSkim-Action` | `@v1` | No | `devskim.yml` |
| `github/codeql-action/upload-sarif` | `@v3` | No | `devskim.yml`, `checkmarx-one.yml` |
| `checkmarx/ast-github-action` | `@8e887bb93dacc44e0f5b64ee2b06d5815f89d4fc` | Yes | `checkmarx-one.yml` |

Other code fetched at build time without a pinned version:

- `dotnet tool install -g dotnet-reportgenerator-globaltool` (no version) in
  `.github/workflows/build.yml`.
- The .NET SDK is selected as `10.0.x` and `11.0.x` (latest patch) in
  `build.yml` and `publish-nuget.yml`; there is no `global.json`.
- Runner images are `ubuntu-latest`, `windows-latest`, `macos-latest`.

### 2.3 Repository settings that affect the pipeline

| Setting | Value | Source |
| --- | --- | --- |
| Default `GITHUB_TOKEN` permission | `read`; workflows may not approve pull requests (`can_approve_pull_request_reviews` false). Until 2026-12-22: `write`, and workflows could approve | `gh api repos/DevOnBike/Security/actions/permissions/workflow`, read on 2026-12-22 after the change |
| Branch protection on `master` | On since 2026-12-22: a pull request is required, with 0 approving reviews; the status checks `linux` and `windows` are required (the jobs of `.github/workflows/build.yml`; `strict` is false); the rule applies to administrators (`enforce_admins` true); force pushes and deletion of the branch are off. Not required: linear history, signed commits, resolved conversations, review by code owners. Until 2026-12-22: none | `gh api repos/DevOnBike/Security/branches/master/protection`, read on 2026-12-22 after the change |
| Rulesets | None | `gh api repos/DevOnBike/Security/rulesets` returns an empty list (read again on 2026-12-22) |
| Secret scanning and push protection | Enabled | `gh api repos/DevOnBike/Security` (`security_and_analysis`) |
| Dependabot alerts | Enabled | `gh api repos/DevOnBike/Security/vulnerability-alerts` returns 204 |
| Dependabot security updates | Enabled (read on 2027-01-01; the snapshot of `85ce898` said disabled) | `gh api repos/DevOnBike/Security` (`security_and_analysis`) |

On `master`, `.github/workflows/build.yml` declares no `permissions`, so its
jobs ran with the default `write` token until 2026-12-22 and run with the
default `read` token since. On this branch every workflow declares its own
permissions.

The two settings were changed on 2026-12-22 by the main session with
`gh api`, on the owner's instruction of that day ("Set the branch protection
and the read-only workflow token. Set it.", as the main session relayed it;
not verified). The values in the table were read for this file after the
change. What the protection does not do:

- No second person reviews a change: 0 approving reviews are required,
  because the one maintainer cannot approve their own pull request.
- An administrator can change or remove the protection. The maintainer is
  the administrator.
- Not required for a merge: the `evidence` job (the `pull_request` trigger of
  `.github/workflows/cra-evidence.yml` has a `paths` filter, so the check
  does not report for a pull request outside those paths, and a required
  check that never reports blocks the merge), the CodeQL checks, and the
  `mac` job, which is switched off.
- Tags and releases are not covered by branch protection.

### 2.4 State of the workflows on 2026-12-22

| Workflow | Observation | Source |
| --- | --- | --- |
| Tests | Success on `master` (run 50652873207, 2026-12-20) | `gh run list` |
| nuget.org | Success on `master` (run 50653132518, 2026-12-20) | `gh run list` |
| CodeQL | Success on `master` (run 50652872753, 2026-12-20) | `gh run list` |
| Checkmarx Scan | Failure on the two most recent runs (50672368070, 50652775838) | `gh run list` |
| DevSkim | No runs returned | `gh run list --workflow devskim.yml` |

Checkmarx: decided on 2026-12-22, the workflow is removed on this branch (see
the top of this file).

DevSkim: GitHub reports the workflow state as `disabled_inactivity`
(`gh api repos/DevOnBike/Security/actions/workflows`, read 2026-12-22). GitHub
disables scheduled workflows of a repository without recent activity, and a
disabled workflow does not run on push or pull request either.

Decided on 2026-12-22: the DevSkim workflow is removed on this branch. CodeQL
remains the static analysis.

### 2.5 Build settings relevant to reproducibility

| Setting | Value | Source |
| --- | --- | --- |
| Central package management | On | `Directory.Packages.props` (`ManagePackageVersionsCentrally`) |
| Transitive pinning | Off | `Directory.Packages.props` (`CentralPackageTransitivePinningEnabled`) |
| Lock files | None | No `packages.lock.json` is tracked |
| Package source configuration | None in the repository (default nuget.org) | No `nuget.config` is tracked |
| Warnings as errors, nullable reference types, `.editorconfig`, `Directory.Build.props` | Not configured on `master`. Corrected on 2027-01-01 for branch `cra-file`: since commit `96e4129` the five rule ids `HMD001` to `HMD005` are errors in the build of the library, and nothing else is (section 6.3). Changed on 2027-01-02 on the same branch: the rule ids are `HMD001` to `HMD022`, nullable reference types are on for the library (`<Nullable>enable</Nullable>`) and a warning of that analysis is an error there; the tests and the benchmark project do not have that analysis on. `.editorconfig` and `Directory.Build.props`: still not configured | On `master`: none of these is tracked, and `Sources/Main/Main.csproj` sets none. On the branch: `Sources/Main/Main.csproj`, properties `WarningsAsErrors` and `Nullable`; `git ls-files` shows no `Directory.Build.props`, `.editorconfig` or `global.json` |
| `unsafe` code in the product | Not enabled on `master` and in the released 11.2.0. Enabled on branch `cra-file` since 2027-01-01 (owner's decision), for two files: the declarations of system calls and the span over the pages of `ProtectedSecret` | `master`: `Sources/Main/Main.csproj` has no `AllowUnsafeBlocks`. Branch `cra-file`: `AllowUnsafeBlocks` in `Sources/Main/Main.csproj`; `Sources/Main/Primitives/UnsafeNativeMethods.cs`, `Sources/Main/Primitives/SecretPages.cs`; `Tests/InteropBoundaryTests.cs` reads the sources and fails for a third file. No workflow run is cited for this here. |

## 3. Dependencies

### 3.1 Direct dependencies of the released library

Versions are set only in `Directory.Packages.props`; references are in
`Sources/Main/Main.csproj`.

| Package | Version | Used for |
| --- | --- | --- |
| `BouncyCastle.Cryptography` | 2.7.0 | Second implementation of each algorithm, FF1, Argon2id, ML-DSA, SLH-DSA, HSS/LMS |
| `Microsoft.AspNetCore.DataProtection` | 11.0.1 | `ISecret` and `Secret` in the public API |
| `Microsoft.Extensions.Options` | 11.0.1 | `IOptions<T>` for the password hashers |
| `System.Security.Cryptography.Pkcs` | 11.0.1 | CMS (`SignedCms`, `EnvelopedCms`), RFC 3161 |

### 3.2 What the published package declares, per target framework

Source: the `.nuspec` of version 11.1.0,
`https://api.nuget.org/v3-flatcontainer/devonbike.heimdall/11.1.0/devonbike.heimdall.nuspec`
(read 2026-12-22).

| Package | `net10.0` group | `net11.0` group |
| --- | --- | --- |
| `BouncyCastle.Cryptography` | 2.7.0 | 2.7.0 |
| `Microsoft.AspNetCore.DataProtection` | 11.0.1 | 11.0.1 |
| `Microsoft.Extensions.Options` | 11.0.1 | not declared |
| `System.Security.Cryptography.Pkcs` | 11.0.1 | 11.0.1 |

`Microsoft.Extensions.Options` is missing from the `net11.0` group because the
.NET 11 SDK treats it as part of the framework and prunes the reference
(`Sources/Main/obj/project.assets.json`, `packagesToPrune` for `net11.0` lists
`Microsoft.Extensions.Options` up to `11.0.32767`; the `net10.0` list does not).

### 3.3 Transitive dependencies of the released library

Source: `dotnet list Sources/Main/Main.csproj package --include-transitive`
(run 2026-12-22).

| Package (all 11.0.1) | `net10.0` | `net11.0` |
| --- | --- | --- |
| `Microsoft.AspNetCore.Cryptography.Internal` | yes | yes |
| `Microsoft.AspNetCore.DataProtection.Abstractions` | yes | yes |
| `System.Security.Cryptography.Xml` | yes | yes |
| `Microsoft.Extensions.Configuration.Abstractions` | yes | no (in the framework) |
| `Microsoft.Extensions.DependencyInjection.Abstractions` | yes | no (in the framework) |
| `Microsoft.Extensions.Diagnostics.Abstractions` | yes | no (in the framework) |
| `Microsoft.Extensions.FileProviders.Abstractions` | yes | no (in the framework) |
| `Microsoft.Extensions.Hosting.Abstractions` | yes | no (in the framework) |
| `Microsoft.Extensions.Logging.Abstractions` | yes | no (in the framework) |
| `Microsoft.Extensions.Primitives` | yes | no (in the framework) |
| `System.Diagnostics.DiagnosticSource` | yes | no (in the framework) |
| `System.Formats.Asn1` | yes | no (in the framework) |

A `net10.0` consumer therefore receives 16 packages (4 direct, 12 transitive),
all Microsoft ones at version 11.0.1. A `net11.0` consumer receives 6 (3
declared, 3 transitive).

The library also depends on the .NET runtime itself for most cryptography
(`System.Security.Cryptography`), for X.509 chain building and for HTTP. That
dependency has no package version; it is whatever runtime the consuming
application runs on.

### 3.4 Dependencies that are not shipped

| Project | Direct | Transitive (resolved for `net10.0`) |
| --- | --- | --- |
| `Tests/Tests.csproj` | `Microsoft.Extensions.TimeProvider.Testing` 11.1.0 (since 2027-01-02), `Microsoft.NET.Test.Sdk` 18.13.0, `Moq` 4.21.0, `QuestPDF` 2026.9.2, `xunit` 2.9.3, `xunit.runner.visualstudio` 4.0.2, `coverlet.collector` 10.1.1, `BouncyCastle.Cryptography` 2.7.0 | `Castle.Core` 5.2.1, `Microsoft.CodeCoverage` 18.13.0, `Microsoft.TestPlatform.ObjectModel` 18.13.0, `Microsoft.TestPlatform.TestHost` 18.13.0, `System.Diagnostics.EventLog` 6.0.0, `xunit.abstractions` 2.0.3, `xunit.analyzers` 1.18.0, `xunit.assert` 2.9.3, `xunit.core` 2.9.3, `xunit.extensibility.core` 2.9.3, `xunit.extensibility.execution` 2.9.3, plus the library's own set from 3.3 |
| `Sources/Benchmark/Benchmarks.csproj` | `BenchmarkDotNet` 0.15.8 | `BenchmarkDotNet.Annotations` 0.15.8, `CommandLineParser` 2.9.1, `Gee.External.Capstone` 2.3.0, `Iced` 1.21.0, `Microsoft.CodeAnalysis.Analyzers` 3.11.0, `Microsoft.CodeAnalysis.Common` 4.14.0, `Microsoft.CodeAnalysis.CSharp` 4.14.0, `Microsoft.Diagnostics.NETCore.Client` 0.2.510501, `Microsoft.Diagnostics.Runtime` 3.1.512801, `Microsoft.Diagnostics.Tracing.TraceEvent` 3.1.21, `Microsoft.DotNet.PlatformAbstractions` 3.1.6, `Microsoft.Extensions.DependencyInjection` 6.0.0, `Microsoft.Extensions.Logging` 6.0.0, `Perfolizer` 0.6.1, `Pragmastat` 3.2.4, `System.CodeDom` 9.0.5, `System.Management` 9.0.5, `System.Reflection.TypeExtensions` 4.7.0, plus the library's own set from 3.3 |

Source: `dotnet list <project> package --include-transitive --framework net10.0`
(run 2026-12-22).

### 3.5 How dependencies are updated

| Mechanism | State | Source |
| --- | --- | --- |
| Automated update pull requests | None | No `.github/dependabot.yml` or Renovate configuration is tracked |
| Dependabot security updates | Enabled (read on 2027-01-01) | See 2.3 |
| Dependabot alerts | Enabled | See 2.3 |
| Manual updates | By editing `Directory.Packages.props` | `git log -- Directory.Packages.props` |
| Vulnerability scan in CI | None | No workflow runs `dotnet list package --vulnerable` or an equivalent |
| Local scan on 2026-12-22 | `dotnet list Security.sln package --vulnerable --include-transitive` reported no vulnerable packages for `Main`, `Tests` and `Benchmarks` | Command output; not stored anywhere (T2 adds a stored report) |

## 4. Network interfaces, default configuration, authentication

The product is a library. It has no process of its own, no configuration file
and no user accounts.

### 4.1 Network

| Direction | Where | Default | Source |
| --- | --- | --- | --- |
| Listening (inbound) | None. The library opens no socket and hosts no server. | n/a | No `HttpListener`, `TcpListener` or `Socket` in `Sources/Main` |
| Outbound: RFC 3161 time-stamping | HTTP POST to a URL the caller supplies (`http` or `https`); response limited to 1 MiB; 30 second timeout on the built-in client | Off. Used only when the caller sets `PdfSigningOptions.TimestampClient`. | `Sources/Main/PdfSigning/AbstractTimestampClient.cs`, `Sources/Main/PdfSigning/PdfSigningOptions.cs` |
| Outbound: certificate chain building | The operating system may download issuer certificates (AIA) and revocation data (CRL, OCSP) from URLs inside the certificates of a validated document | On `master`: chain building off (`ValidateCertificateChain` is `false`); revocation `NoCheck`; nothing stops AIA downloads once chain building is on. On this branch: `DisableCertificateDownloads` is set unless the caller sets `AllowCertificateDownloads` (from pull request #8), and, since commit `49fa812` for 11.2.0, chain building is on by default (`ValidateCertificateChain` is `true`); revocation stays `NoCheck`. | `Sources/Main/PdfSigning/AbstractPdfSignatureValidator.cs` (`BuildChain`), `Sources/Main/PdfSigning/PdfValidationOptions.cs` |

The time-stamping client accepts plain `http` URLs
(`Sources/Main/PdfSigning/AbstractTimestampClient.cs`, constructor). RFC 3161
responses are signed, and the client checks status, nonce and message imprint
(`Sources/Main/PdfSigning/MicrosoftTimestampClient.cs`,
`Sources/Main/PdfSigning/BouncyCastleTimestampClient.cs`).

### 4.2 Default configuration

| Area | Default | Source |
| --- | --- | --- |
| PBKDF2 | 600 000 iterations, HMAC-SHA256, 32-byte salt, 32-byte hash; verify accepts 1 000 to 10 000 000 iterations | `Sources/Main/Hashing/PasswordHasherOptions.cs` |
| Argon2id | 19 456 KiB, 2 passes, parallelism 1, 16-byte salt, 32-byte hash; verify accepts 8 MiB to 1 GiB, 1 to 16 passes, parallelism up to 8 | `Sources/Main/Hashing/Argon2PasswordHasherOptions.cs` |
| PDF signing | Invisible signature, `adbe.pkcs7.detached`, no timestamp, 16 384-byte signature placeholder | `Sources/Main/PdfSigning/PdfSigningOptions.cs` |
| PDF validation, `master` and the released 11.1.0 | Integrity only; no chain building, no revocation check; no limit on the document size | `Sources/Main/PdfSigning/PdfValidationOptions.cs` on `master` |
| PDF validation, 11.2.0 (commit `49fa812`; released on 2026-12-22, corrected here on 2027-01-01; the fixes for HEIM-2027-002 change this row, see the top of this file) | Certificate chain checked (`ValidateCertificateChain` is `true`) against `TrustedCertificates`, or the trust store of the operating system when that list is empty; certificate downloads off; no revocation check (`NoCheck`); weak algorithms and unsuitable certificate purposes rejected; documents above `MaxDocumentLength` (256 MiB, `PdfLimits.DefaultMaxDocumentLength`) rejected. Integrity-only validation is the explicit opt-out | `Sources/Main/PdfSigning/PdfValidationOptions.cs`, `Sources/Main/PdfSigning/PdfLimits.cs`; pinned by `ValidationOptions_Should_BeSafeByDefault` in `Tests/PdfSigning/HostileInputTests.cs` |
| Random numbers | `DefaultRandom` (operating system generator) | `Sources/Main/Randomization/DefaultRandom.cs` |

### 4.3 Authentication and secrets

| Topic | Fact | Source |
| --- | --- | --- |
| Authentication of users | None; the library has no users or sessions | n/a |
| Authentication to a time-stamping authority | Configured by the caller on the `HttpClient` it passes in | `Sources/Main/PdfSigning/AbstractTimestampClient.cs` (class summary) |
| Keys | Supplied by the caller as `ISecret`, copied into buffers that are zeroed on dispose; the library stores no key. Added on 2027-01-02 for branch `cra-file` (11.3.0, not released): the branch also has classes that hold a key in the memory of the process between two uses, when the application makes such an object: `ProtectedSecret` (commit `05d9712`; internal since `1d2549e`) and `SecretVault` with `SealedSecret` (commit `673ff9c`). What they do not protect against, also for the swap space and for a dump of the process, is in `Sources/Main/Primitives/README.md`; it was not assessed for this file. In 11.3.0 the two types named as source are in the namespace `DevOnBike.Heimdall.Primitives`; in 11.2.0 they are in `DevOnBike.Heimdall` | `Sources/Main/Primitives/SafeByteArray.cs`, `Sources/Main/Primitives/SafeByteSpan.cs`, `Sources/Main/Cryptography/SecretExtensions.cs` |
| Signing certificates | Supplied by the caller as `X509Certificate2`. Added on 2027-01-02 for branch `cra-file` (11.3.0, not released): the private key can come as `ISecret` in place of the certificate (`PrivateKey`) | `Sources/Main/PdfSigning/PdfSigningOptions.cs`, `Sources/Main/PdfSigning/CertificateKey.cs` |
| Secrets in the repository | None found by GitHub secret scanning (enabled, see 2.3) | Repository setting |
| Release credential | No stored API key; short-lived key from NuGet Trusted Publishing | `.github/workflows/publish-nuget.yml` (step "NuGet login (OIDC)") |

### 4.4 Files the library writes

| What | Where | Source |
| --- | --- | --- |
| Spool file for non-seekable PDF input | System temp directory, `heimdall-pdf-<guid>.tmp`, deleted afterwards | `Sources/Main/PdfSigning/AbstractPdfSigner.cs` (`CreateSpool`) |
| Signed output | A temporary file next to the target, then moved over it | `Sources/Main/PdfSigning/AbstractPdfSigner.cs` (`Sign(string, string, …)`) |

On `master` these files get the default permissions of the process. Pull
request #8 makes them owner-only on Unix.

## 5. Places where the product parses data from outside

"Outside" means bytes or text that the calling application passes in and may
have received from a third party. Each row is a trust boundary for T6.

| # | Input | Entry points | Parser | Changed by open work |
| --- | --- | --- | --- | --- |
| P1 | PDF document to sign (bytes, stream, file path) | `IPdfSigner.Sign`, `SignAsync` in `Sources/Main/PdfSigning/Abstractions/IPdfSigner.cs` | Hand-written: `Sources/Main/PdfSigning/PdfStructure.cs`, `PdfScanner.cs`, `PdfStreamDecoder.cs` (zlib inflate, PNG predictor), `PdfBytes.cs`, `PdfText.cs`, `PdfObjectRewrite.cs` | PR #8 |
| P2 | PDF document to validate | `IPdfSignatureValidator.Validate` in `Sources/Main/PdfSigning/Abstractions/IPdfSignatureValidator.cs` | Same PDF parser, then `Sources/Main/PdfSigning/AbstractPdfSignatureValidator.cs` (`/ByteRange`, `/Contents`, `/M` date) | PR #8 |
| P3 | CMS signature and certificates embedded in a PDF | `Sources/Main/PdfSigning/MicrosoftPdfSignatureValidator.cs`, `BouncyCastlePdfSignatureValidator.cs` | `System.Security.Cryptography.Pkcs` and Bouncy Castle ASN.1 decoders; X.509 chain engine of the operating system | PR #8 |
| P4 | RFC 3161 response from a time-stamping authority (network) | `Sources/Main/PdfSigning/AbstractTimestampClient.cs` (`GetTimestampToken`) | `MicrosoftTimestampClient.cs`, `BouncyCastleTimestampClient.cs` | No |
| P5 | Time-stamp token inside a validated signature | `Sources/Main/PdfSigning/MicrosoftPdfSignatureValidator.cs`, `BouncyCastlePdfSignatureValidator.cs` | Same decoders as P3 | PR #8 |
| P6 | Stored password record (PHC string or legacy `iterations;salt;hash`) | `IPasswordHasher.Verify` in `Sources/Main/Hashing/Abstractions/IPasswordHasher.cs` | `Sources/Main/Hashing/Pbkdf2PasswordHasher.cs` (`ParsePhc`, `ParseLegacy`), `Sources/Main/Hashing/Argon2idPasswordHasher.cs` (`Verify`) | `hardening_stage2` |
| P7 | E-mail address and credit card number (text) | `Sources/Main/FormatPreservingEncryption/EmailFpe.cs`, `CreditCardFpe.cs` | `System.Net.Mail.MailAddress` for e-mail; alphabet mapping in `AbstractFormatPreservingEncryption.cs` | `hardening_stage2` |
| P8 | AEAD ciphertext (`nonce + tag + ciphertext`) | `Decrypt` in `Sources/Main/Cryptography/AbstractChaCha20Poly1305.cs`, `AbstractXChaCha20Poly1305.cs`, `MicrosoftAesGcm.cs`, `BouncyCastleAesGcm.cs`, `BouncyCastleAesGcmSiv.cs`, `BouncyCastleAsconAead128.cs` | Fixed-offset slicing, then tag check | No |
| P9 | Streaming AEAD container (header, chunk lengths) | `Sources/Main/Cryptography/AbstractStreamingAesGcm.cs`, `MicrosoftStreamingAesGcm.cs`, `BouncyCastleStreamingAesGcm.cs` | Hand-written chunk framing | No |
| P10 | Wrapped key (AES-KW) | `Sources/Main/Cryptography/MicrosoftAesKeyWrap.cs`, `BouncyCastleAesKeyWrap.cs` | Runtime and Bouncy Castle | No |
| P11 | HPKE ciphertext and encapsulated key | `Sources/Main/Cryptography/MicrosoftHpke.cs`, `Sources/Main/PostQuantumCryptography/HybridDecryptor.cs` | Runtime | No |
| P12 | Public and private keys as DER (PKCS#8, SubjectPublicKeyInfo) | `Sources/Main/PostQuantumCryptography/MlKemEncapsulation.cs`, `MicrosoftMlKemEncapsulation.cs`, `CompositeMlKemEncapsulation.cs`, `MlDsaSigner.cs`, `MicrosoftMlDsaSigner.cs`, `SlhDsaSigner.cs`, `MicrosoftSlhDsaSigner.cs`, `Ed25519Signer.cs`, `HybridKeyAgreement.cs` | Runtime and Bouncy Castle ASN.1 decoders | No |
| P13 | Signatures to verify | `ISigner.VerifySignature` in `Sources/Main/Cryptography/Abstractions/ISigner.cs`; `IStatefulSigner` in `Sources/Main/PostQuantumCryptography/Abstractions/IStatefulSigner.cs` | Runtime and Bouncy Castle | No |
| P14 | HSS/LMS keys and signatures (RFC 8554 binary encoding) | `Sources/Main/PostQuantumCryptography/HssSigner.cs` | Bouncy Castle | No |
| P15 | KEM ciphertexts and hybrid envelopes | `Sources/Main/PostQuantumCryptography/HybridDecryptor.cs`, `PqcEnvelopedCryptoService.cs`, `Contracts/PqcEnvelopedEncryptedData.cs`, `Contracts/HybridCiphertext.cs` | Hand-written field handling plus runtime and Bouncy Castle | No |
| P16 | CMS `EnvelopedData` with ML-KEM recipients | `Sources/Main/PostQuantumCryptography/MlKemEnvelopedCms.cs` | `System.Security.Cryptography.Pkcs` and Bouncy Castle | No |
| P17 | Options objects supplied by the application | `Sources/Main/Hashing/PasswordHasherOptions.cs`, `Argon2PasswordHasherOptions.cs`, `Sources/Main/PdfSigning/PdfSigningOptions.cs`, `PdfSignatureAppearance.cs`, `PdfValidationOptions.cs` | Property values used directly; `PdfSigningOptions` and `PdfSignatureAppearance` have `Validate` methods, the hasher options have none on `master` | PR #8, `hardening_stage2` |

Not parsed by the product: environment variables, command-line arguments,
configuration files and registry keys. The only reads of environment variables
are in the tests (`Tests/PdfSigning/QuestPdfSigningTests.cs`).

## 6. Existing security material

### 6.1 Policy and process documents

| Item | State | Source |
| --- | --- | --- |
| `SECURITY.md` | Does not exist | `git ls-files` |
| Private vulnerability reporting on GitHub | Enabled | `gh api repos/DevOnBike/Security/private-vulnerability-reporting` returns `{"enabled":true}` |
| Published security advisories | None. Read again on 2027-01-01, after the release of 11.2.0: none | `gh api repos/DevOnBike/Security/security-advisories` returns an empty list |
| Vulnerability register, disclosure policy, support period statement | Do not exist | `git ls-files` |
| Changelog or release notes | Did not exist on `master` at the snapshot. Corrected on 2027-01-01: `CHANGELOG.md` (first entry 11.2.0) and `PackageReleaseNotes` in `Sources/Main/Main.csproj` are on `master` since commit `7a10fc7`, and 11.2.0 is released with them. On branch `cra-file` the changelog has a section 11.3.0, which is not released | `git ls-tree origin/master`; release `v11.2.0` |
| Contributor and agent guide with security invariants | Exists | `AGENTS.md` (section "Conventions and invariants") |
| Design note for PDF signing, with scope and limits | Exists | `docs/pdf-signing-plan.md` |
| User documentation | Exists | `README.md`, `Sources/Main/README.md` (packed into the package), `Sources/Main/Hashing/README.md` |
| Hardening plan | Exists on branch `hardening_11_1_1` only | `docs/hardening-plan.md` in pull request #8 |

Read on 2027-01-01 with `git ls-tree origin/master`: since commit `7a10fc7`
the default branch holds `SECURITY.md`, `CHANGELOG.md`, this folder with the
vulnerability register, and `.github/dependabot.yml`. The rows "Does not
exist" and "Do not exist" above show the snapshot only.

### 6.2 Tests

Framework: xUnit, run once per target framework on Linux, Windows and macOS
(`.github/workflows/build.yml`). The count on `master` was 464 tests for
`net10.0` and 475 for `net11.0` (local run during the 11.1.0 work; T2 will store
a test report as evidence).

| Kind | Files |
| --- | --- |
| Known-answer tests against published vectors | `Tests/Cryptography/HChaCha20Tests.cs` (IETF XChaCha draft), `Tests/FormatPreservingEncryption/FpeTests.cs` (NIST FF1), `Tests/Cryptography/HkdfKeyDerivationFunctionTests.cs` (RFC 5869), `Tests/Cryptography/AesKeyWrapTests.cs` (RFC 5649), `Tests/Cryptography/AesGcmSivTests.cs` (RFC 8452), `Tests/Pqc/Ed25519Tests.cs` (RFC 8032) |
| Cross-implementation tests (pure .NET against Bouncy Castle) | `*_Compare_ShouldWork` tests, for example in `Tests/Cryptography/CryptographyTests.cs`, `Tests/Cryptography/AesGcmTests.cs`, `Tests/PdfSigning/PdfSignerTests.cs` |
| Tamper and downgrade tests | `Tests/Hashing/Pbkdf2PasswordHasherTests.cs`, `Tests/Hashing/Argon2idPasswordHasherTests.cs`, `Tests/PdfSigning/PdfSignatureValidatorTests.cs`, `Tests/Cryptography/StreamingAesGcmTests.cs` |
| PDF structure and interoperability | `Tests/PdfSigning/XrefStreamTests.cs`, `AcroFormTests.cs`, `QuestPdfSigningTests.cs`, `StreamingSigningTests.cs`, `VisibleSignatureTests.cs`, `PdfTimestampTests.cs`, `PdfBytesTests.cs` |
| Memory wiping | `Tests/SafeMemoryTests.cs` |
| Hostile-input and fuzz-style tests | None on `master`. `Tests/PdfSigning/HostileInputTests.cs` is in pull request #8; `Tests/Hashing/HostileRecordTests.cs` and `Tests/FormatPreservingEncryption/EmailFpeTests.cs` are on branch `hardening_stage2`. All three are merged into this branch. Added on this branch on 2026-12-22: `Tests/Pqc/HostileKeyAndSignatureTests.cs` (keys, signatures and encapsulations; records the current behaviour). |

Vectors not yet pinned: NIST ACVP for ML-KEM, ML-DSA and SLH-DSA, and RFC 9106
for Argon2id (no such test file is tracked).

### 6.3 Static analysis and scanning

| Tool | State | Source |
| --- | --- | --- |
| CodeQL (GitHub default setup, C# and Actions) | Running; last analysis of `master` on 2026-12-20 | `gh api repos/DevOnBike/Security/code-scanning/analyses` |
| DevSkim | Workflow present, no runs | `.github/workflows/devskim.yml`, see 2.4 |
| Checkmarx One | Workflow present, failing | `.github/workflows/checkmarx-one.yml`, see 2.4 |
| .NET analyzers | On `master` and in the released 11.2.0: SDK defaults only; no analysis level, no warnings-as-errors. Corrected on 2027-01-01 for branch `cra-file` (commit `96e4129`, pull request #14, not merged): the build of the library runs five compiler rules of this repository, and each is an error: `HMD001` (`async void`), `HMD002` (a thread that blocks on a task), `HMD003` (an interpolated string that depends on the culture of the machine), `HMD004` (a new exception thrown in a `catch` block without the caught one), `HMD005` (`default` that is not `null` in a nullable value type). `HMD006` (a new ordinary byte array for a value that is a secret by its name; the rule reads the name and does not follow a value) was added on the same branch on 2027-01-01 (`Sources/Analyzers/SecretInOrdinaryArrayAnalyzer.cs`); the run that this row cites is older than that rule. Added on the same branch on 2027-01-02: `HMD007` to `HMD011` (five rules for the types of `Sources/Main/Primitives`: a secret buffer or an open read without `using`, a `SafeByteArray` that outlives one method, a secret that goes into an ordinary array, a buffer that leaves the method of its `using`, a copy of an open secret) and `HMD012` to `HMD014` (no `out` parameter in a declaration, a `Try` method returns `bool`, a method that returns `null` has a nullable return type) and `HMD015` (a `DebuggerDisplay` attribute names one private member of its type), `HMD016` (the library makes its own exception types and not those of the platform) and `HMD017` (an exception type holds its texts itself), and `HMD018` (one file holds one type and has its name); `HMD012`, `HMD013` and `HMD015` are errors in the benchmark project too. This row cites no workflow run for `HMD007` to `HMD018`. The rules have tests for the shapes that must report and for those that must not. Limits: these are eighteen specific rules, not a general analysis, and each has its own limits (`Sources/Analyzers/README.md`, "Limits"). No `AnalysisLevel`, `AnalysisMode` or `TreatWarningsAsErrors` is set, no `Directory.Build.props` and no `.editorconfig` exists, so every other diagnostic keeps its SDK default. Nullable reference types are on for `Sources/Main` since 2027-01-02, with their warnings as errors, and off for the tests and the benchmark project. Fifteen of the eighteen rules are errors in `Sources/Main` only; the benchmark project switches them off. No rule runs over the tests. The analyzer project is build-time tooling and is not in the package. A build that passes shows that the rules report nothing in the library; it does not show that the compiler loaded them (a compiler package newer than the SDK's compiler makes every rule silent, as the comment in `Directory.Packages.props` says) | `Sources/Analyzers/` (the analyzer classes, `README.md`, `Analyzers.csproj`); `Sources/Main/Main.csproj` (`WarningsAsErrors`; the project reference with `OutputItemType="Analyzer"`, `ReferenceOutputAssembly="false"`, `PrivateAssets="all"`); `Tests/Analyzers/AnalyzersTests.cs`, `Tests/Analyzers/PrimitivesAnalyzersTests.cs`, `Tests/Analyzers/MethodFormAnalyzersTests.cs`, `Tests/Analyzers/DebuggerDisplayAnalyzerTests.cs`, `Tests/Analyzers/ExceptionAnalyzersTests.cs`, `Tests/Analyzers/OneTypePerFileAnalyzerTests.cs`; `Sources/Benchmark/Benchmarks.csproj` (`WarningsAsErrors`, `NoWarn`); `Directory.Packages.props` (`Microsoft.CodeAnalysis.CSharp` 5.0.0). Run 53145819934 of the workflow "Tests" on commit `29e4887`, which contains `96e4129`: success on Linux and on Windows; its log was not read for the analyzer tests |
| Code coverage | Collected on Linux and uploaded to Codecov | `.github/workflows/build.yml` (steps "Test", "Upload coverage to Codecov") |
| Secret scanning with push protection | Enabled | See 2.3 |
| Dependency vulnerability scanning | Dependabot alerts only; nothing in CI | See 3.5 |
| SBOM | None | No workflow generates one |
| Build provenance or package signing | None | `.github/workflows/publish-nuget.yml` |

Open alerts on `master`, read on 2026-12-22 with the owner's permission
(counts only):

| Source | Open alerts | Detail | Query |
| --- | --- | --- | --- |
| Code scanning, tool CodeQL | 3 | Security severity "medium" | `gh api "repos/DevOnBike/Security/code-scanning/alerts?state=open"` |
| Code scanning, tool DevSkim | 16 at the first reading; 1 after the dismissals of 2026-12-22 (section 6.3 below) | 2 "error", 1 "warning", 13 "note"; from analyses made before GitHub disabled the workflow | Same query |
| Dependabot | 0 | | `gh api "repos/DevOnBike/Security/dependabot/alerts?state=open"` |
| Secret scanning | 0 | | `gh api "repos/DevOnBike/Security/secret-scanning/alerts?state=open"` |

First the alerts were counted only. Later on 2026-12-22 they were read, with
the owner's permission, and a proposal was made for each. The same day the
main session dismissed the 15 DevSkim alerts of the proposal with `gh api`,
each with a reason, on the owner's instruction (as the main session relayed
it). Read for this file after that, with the same query and with
`state=dismissed`: 4 alerts are open (CodeQL 1, 3 and 4; DevSkim 7) and 15
are dismissed. The table lists the 19 alerts as they were read first, with
the state of each group.

| Tool, rule | Alerts | Where | What was found | Proposal and state |
| --- | --- | --- | --- | --- |
| CodeQL, `actions/missing-workflow-permissions` | 3 (numbers 1, 3, 4) | `.github/workflows/build.yml` on `master` | The workflow declares no `permissions` on `master` (section 2.3) | Fixed on this branch: `build.yml` declares `permissions: contents: read`. Expected to close after the merge; not verified on `master`. Read on 2027-01-01: GitHub closed the three as "fixed" on 2026-12-22, 21:28 UTC, after the merge |
| DevSkim, DS172412 ("unsafe code") | 12 | Six files under `Sources/Main`: `Cryptography/MicrosoftChaCha20Poly1305.cs`, `Cryptography/BouncyCastleChaCha20Poly1305.cs`, `Cryptography/MicrosoftXChaCha20Poly1305.cs`, `Cryptography/BouncyCastleXChaCha20Poly1305.cs`, `FormatPreservingEncryption/CreditCardFpe.cs`, `FormatPreservingEncryption/EmailFpe.cs` | The flagged code no longer exists: `git grep -n "unsafe" origin/master -- Sources Tests` returns nothing, and the same search on this branch returned nothing on 2026-12-22. Since 2027-01-01 the branch has `unsafe` code in two other files (section 2.5, row "`unsafe` code in the product"); whether DevSkim reports them is not checked | Dismissed on 2026-12-22 as "false positive", with that reason |
| DevSkim, DS173237 | 2 | `Tests/Hashing/Sha3256Tests.cs` | A digest of a public test vector, not a secret | Dismissed on 2026-12-22 as "false positive" (alerts 13 and 16) |
| DevSkim, DS440100 | 1 | `Tests/Pqc/HybridTests.cs` | A named elliptic curve in a test (secp256r1) | Dismissed on 2026-12-22 as "used in tests" (alert 18) |
| DevSkim, DS113853 | 1 | `cleanup.ps1`, line 1 | `Set-ExecutionPolicy Unrestricted -Force` in a developer script. A real finding. The script is not part of the package and is not used by CI (section 7) | Fixed on this branch: the line is removed (commit `03e6006`). Not verified on `master`. Open (alert 7). The alert does not close by itself, because DevSkim no longer runs (see the limits below); it is to be dismissed as fixed after the merge. Read on 2027-01-01: dismissed on 2026-12-22, 21:48 UTC, with the reason "won't fix" (the API has no reason "fixed"); the line is gone from `master` since commit `7a10fc7` |

Limits of this reading:

- DevSkim last analysed commit `d7fb07c`, which is older than the snapshot of
  this file, and its workflow is removed. Its alerts never close by
  themselves, and they say nothing about code added after that commit.
- No open alert points at a live weakness in `Sources/Main`. That is a
  statement about these 19 alerts only, not about the code.
- The DevSkim severities counted above (2 "error", 1 "warning", 13 "note")
  were not matched to the rules for this file.

State on 2026-12-22: 4 alerts are open and wait for the merge. The 3 CodeQL
alerts are expected to close when `master` holds the fixed `build.yml`; that
was not verified. The alert of `cleanup.ps1` (fixed in commit `03e6006`) is
to be dismissed by hand after the merge. Nobody outside the project checked
the 15 dismissals.

State on 2027-01-01, read with
`gh api "repos/DevOnBike/Security/code-scanning/alerts"`: no alert is open.
Of the 4 that waited for the merge, the 3 CodeQL alerts (1, 3, 4) have the
state "fixed" since 2026-12-22, 21:28 UTC, and the DevSkim alert of
`cleanup.ps1` (7) was dismissed on 2026-12-22, 21:48 UTC, with the reason
"won't fix". The 22 alerts of the repository are now 16 dismissed and 6
fixed (3 of the 6 were fixed before the first reading and are not among the
19). CodeQL analysed `master` at commit `7a10fc7` on 2026-12-26 and the head
of pull request #14 (`29e4887`) on 2027-01-01. Who dismissed alert 7 was not
read. The fixes for HEIM-2027-001 to HEIM-2027-003 are not committed, so no
analysis of them exists.

### 6.4 Independent verification done so far

| What | Result | Where recorded |
| --- | --- | --- |
| Signed sample PDFs validated with pyHanko and with OpenSSL `cms -verify` | Reported as passing during the 11.1.0 and PR #8 work | Pull request #8 description only; the scripts and their output are not in the repository |

Decided on 2026-12-22: the pipeline is to run the external validation and
attach the result to each release. That step does not exist yet
(`evidence/README.md`, section 6), so today this validation is not evidence.

## 7. Other tracked content

| Path | What it is | Relevance |
| --- | --- | --- |
| `.claude/` (agents, commands, skills; on this branch also `output-styles`) | Tooling files for an AI coding assistant; several describe a different project | Not part of the product and not packed. Replaced on this branch (see the top of this file). |
| `cleanup.ps1`, `cleanup.cmd` | Local clean-up scripts; on `master`, `cleanup.ps1` line 1 runs `Set-ExecutionPolicy Unrestricted -Force` (removed on this branch, commit `03e6006`) | Developer machine only; not used by CI |
| `Sources/Benchmark/` | BenchmarkDotNet console application | Not packed (`IsPackable` is `false`) |
| `.idea/`, `.vs/` | IDE folders in the working copy | Not tracked |

## 8. Questions of this inventory and their state

1. Answered on 2026-12-22 (owner's statements, not verified): the publisher
   is `Sharp IT, Maciej Rychter`, a sole proprietorship (a natural person who
   does business, not a legal person; this corrects the earlier answer "a
   company"), in `Warsaw, Poland`; the contact e-mail is
   `devonbike@gmail.com`. The full postal address is not recorded
   (`01-scope-and-role.md`, section 7).
2. Closed: the Checkmarx workflow is removed on this branch (2.4).
3. Closed: the DevSkim workflow is removed on this branch (2.4).
4. The 19 open code scanning alerts were read on 2026-12-22 (6.3). 15 were dismissed that day with a reason each; the fix of `cleanup.ps1` is done on this branch. 4 alerts are open until after the merge. Read on 2027-01-01: none is open; 3 were closed by GitHub as fixed and 1 was dismissed on 2026-12-22 (6.3).
5. Decided: release assets, produced by the pipeline; the step is not built yet (6.4).
6. Closed: `.claude/` is replaced on this branch (7). Decided on 2026-12-22: the history of `master` is not rewritten; the old files stay in it.
