# 04 Technical documentation (skeleton)

Task T8 of [CRA-TASK.md](CRA-TASK.md). This file follows the list of Annex VII
of Regulation (EU) 2024/2847 ("the regulation") and says, for each item, where
its content is in this repository, or that it is missing. It also says how the
documents and the evidence are kept (section 3).

Status of this file:

- It is a skeleton and an index, not the finished technical documentation of
  Art. 31. Several items are incomplete or missing; they are marked.
- It is a voluntary record. The owner decided on 2026-12-22 that the publisher
  is not treated as the manufacturer today
  ([01-scope-and-role.md](01-scope-and-role.md), sections 4.9 and 7).
- It makes no statement that the product meets the regulation. The status of
  each requirement is in [03-annex-I-mapping.md](03-annex-I-mapping.md).

Items are named by their number and a short neutral label; the wording of the
legal text is not reproduced.

## 1. Product this documentation is for

| Item | Value | Source |
| --- | --- | --- |
| Name | `DevOnBike.Heimdall` | `Sources/Main/Main.csproj` (`PackageId`) |
| Type | Software library for .NET, distributed as a NuGet package | [00-inventory.md](00-inventory.md), section 1 |
| Version described | 11.2.0, built for `net10.0` and `net11.0`; released on 2026-12-22 (corrected on 2027-01-01; the file said "not released"). Branch `cra-file` holds 11.3.0 since 2027-01-02 (11.2.1 from commit `96e4129` until then), with the fixes of the register entries HEIM-2027-001 to HEIM-2027-003 and a new public class, `ProtectedSecret`; it is not released, and this file does not describe it. Added later on 2027-01-02, uncommitted in the working tree of that branch: two more public classes, `SecretVault` and `SealedSecret`, and the namespace `DevOnBike.Heimdall.Primitives` for the types that hold key material, which is a breaking source change for a caller that names `SafeByteArray` or `SafeByteSpan` ([05-user-information.md](05-user-information.md), "Status of this file"). Added later still on 2027-01-02, also uncommitted: the fixes of the register entries HEIM-2027-004 to HEIM-2027-006, which add bounds and rules to PDF validation, to the time-stamp clients and to hybrid decryption; this file does not describe them | Release `v11.2.0`, whose tag points at commit `7a10fc7`; `Sources/Main/Main.csproj` (`Version`, `TargetFrameworks`) |
| Source | `https://github.com/DevOnBike/Security` | `Sources/Main/Main.csproj` (`RepositoryUrl`) |
| Licence | MIT | `Sources/Main/Main.csproj` (`PackageLicenseExpression`) |
| Name and address of the publisher | `Sharp IT, Maciej Rychter`, a sole proprietorship (a natural person who does business, not a legal person). Address as given: `Warsaw, Poland`, a city only. The full postal address is not recorded here | Owner's statements of 2026-12-22, not verified ([01-scope-and-role.md](01-scope-and-role.md), section 7). The owner chose to publish these values |
| Category | Default category (owner's decision of 2026-12-22) | [01-scope-and-role.md](01-scope-and-role.md), sections 5 and 7 |

## 2. The items of Annex VII

"Present" means the content exists in the file named. It does not mean the
content is complete or sufficient.

| Item | Short label | State | Where the content is | What is missing |
| --- | --- | --- | --- | --- |
| 1(a) | General description: intended purpose | Present | [02-risk-assessment.md](02-risk-assessment.md), section 2; `README.md` ("Features"); package description in `Sources/Main/Main.csproj` | Nothing known |
| 1(b) | Versions of software that affect the essential requirements | Present, in part | Version 11.2.0 of the library (`Sources/Main/Main.csproj`); dependency versions for each target framework in `Directory.Packages.props` and [00-inventory.md](00-inventory.md), section 3; the SBOM of each run ([evidence/README.md](evidence/README.md), section 1) | Corrected on 2027-01-01: a list exists for one released version, 11.2.0 (the two SBOM files of release `v11.2.0`; [evidence/README.md](evidence/README.md), section 3), and for none before it. The .NET runtime version in use is the integrator's choice and is not recorded |
| 1(c) | Photographs or illustrations of a hardware product | Not applicable | The product is software only | |
| 1(d) | User information and instructions (Annex II) | Present, in part | [05-user-information.md](05-user-information.md) | See the gaps in that file |
| 2(a) | Design and development; system architecture | Present, in part | `AGENTS.md` ("Layout", "Conventions and invariants"); `docs/pdf-signing-plan.md`; `docs/hardening-plan.md`; the trust boundaries in [00-inventory.md](00-inventory.md), section 5; wire formats in the class summaries (for example `Sources/Main/Cryptography/AbstractStreamingAesGcm.cs`) | No single architecture description and no diagram. The description is spread over the files named |
| 2(b) | Vulnerability handling: process, SBOM, disclosure policy, contact address, secure distribution of updates | Present, in part | [07-vulnerability-handling.md](07-vulnerability-handling.md) (process; section 8 is the policy); `SECURITY.md` (contact: the private reporting form of GitHub and, since 2026-12-22, an e-mail address); [registers/vulnerabilities.md](registers/vulnerabilities.md); SBOM and distribution in [evidence/README.md](evidence/README.md); `.github/workflows/publish-nuget.yml` | Corrected on 2027-01-01: `SECURITY.md` is on the default branch since commit `7a10fc7`. The process has not been used for a report from outside; for the findings of its own reviews the rule on private handling was not kept ([registers/vulnerabilities.md](registers/vulnerabilities.md), notes). [08-reporting-procedure.md](08-reporting-procedure.md) has no notification end-point yet |
| 2(c) | Production and monitoring processes and their validation | Present, in part | Build, test and release: [00-inventory.md](00-inventory.md), section 2, and [evidence/README.md](evidence/README.md); workflows `.github/workflows/build.yml`, `cra-evidence.yml`, `publish-nuget.yml`; dependency monitoring in `.github/dependabot.yml`; validation of the release workflow: dry run 51097220172, and the release run 51174842972 for 11.2.0, checked on 2027-01-01 ([evidence/README.md](evidence/README.md), section 3) | Corrected on 2027-01-01: the `publish` and `release` jobs ran once, for 11.2.0. No monitoring of the released package after publication is defined beyond the dependency scan and Dependabot |
| 3 | Risk assessment, and how Part I of Annex I applies | Present | [02-risk-assessment.md](02-risk-assessment.md) (section 9 for the applicability of Part I, point (2)); [03-annex-I-mapping.md](03-annex-I-mapping.md) | The ratings wait for the owner's confirmation; the owner will read the file first. The three "not applicable" points were confirmed by the owner on 2026-12-22; their justification (Art. 13(4)) is the owner's reading, with no example for a library in the Commission guidance |
| 4 | Information used to set the support period | Present, in part | [09-support-period.md](09-support-period.md) | Its section 4 has open questions (expected time of use, runtime support dates), and the fit with Art. 13(8) and 13(10) is not confirmed. Only the 11.x line is supported since the owner's decision of 2026-12-22 |
| 5 | Harmonised standards, common specifications or certification schemes applied; otherwise the solutions adopted | Present, in part | None is applied. The solutions adopted are described in [03-annex-I-mapping.md](03-annex-I-mapping.md). Other technical specifications the product implements are in section 2.1 below | No published reference of a harmonised standard for the regulation was found on 2026-12-22. Pages of the Commission read that day: `https://digital-strategy.ec.europa.eu/en/policies/cra-standardisation` (last update 23 November 2026: a standardisation request, M/606, for 41 standards; delivery dates of some extended on 10 November 2026; no reference in the Official Journal named), `https://digital-strategy.ec.europa.eu/en/factpages/cyber-resilience-act-implementation` (last update 14 December 2026: deliverables planned, none named as published) and `https://single-market-economy.ec.europa.eu/single-market/goods/european-standards/harmonised-standards_en` (no entry for the regulation). The Official Journal itself was not searched, so this is not proof that none is published |
| 6 | Test reports | Present, in part | Test report (TRX) and coverage report of each workflow run ([evidence/README.md](evidence/README.md), section 1); the mapping of tests to threats in [02-risk-assessment.md](02-risk-assessment.md), section 6 | Run artefacts expire after 90 days. Corrected on 2027-01-01: the test report of 11.2.0 is kept with release `v11.2.0` (1011 tests for `net10.0`, 1035 for `net11.0`, 0 failed); the coverage report is not among the release assets. No test report exists for the vulnerability handling process, which has not been used. No test by a party outside the project |
| 7 | Copy of the EU declaration of conformity | Missing | [06-eu-declaration-of-conformity.DRAFT.md](06-eu-declaration-of-conformity.DRAFT.md) is an unsigned template | No declaration exists. None can be made while requirements have the status "partly met" or "not met" |
| 8 | SBOM, on a reasoned request of an authority | Present, in part | `sbom-net10.0.cdx.json`, `sbom-net11.0.cdx.json` from `.github/workflows/cra-evidence.yml` ([evidence/README.md](evidence/README.md)) | Kept with a release from 11.2.0 on, the first release made with the pipeline (read on 2027-01-01). None for the versions before it |

### 2.1 Technical specifications the product implements

This list supports item 5. It names specifications that the code implements and,
where a test pins the implementation to published vectors, that test. It is not
a statement that the product was assessed against them.

| Specification | Used for | Pinned by published vectors |
| --- | --- | --- |
| RFC 8439 | ChaCha20-Poly1305 | No |
| draft-irtf-cfrg-xchacha | XChaCha20-Poly1305, HChaCha20 | `Tests/Cryptography/HChaCha20Tests.cs` |
| NIST SP 800-38D | AES-256-GCM | No |
| RFC 8452 | AES-256-GCM-SIV | `Tests/Cryptography/AesGcmSivTests.cs` |
| NIST SP 800-232 | Ascon-AEAD128 | No |
| RFC 5869 | HKDF | `Tests/Cryptography/HkdfKeyDerivationFunctionTests.cs` |
| RFC 5649 | AES key wrap | `Tests/Cryptography/AesKeyWrapTests.cs` |
| NIST SP 800-38G | FF1 format-preserving encryption | `Tests/FormatPreservingEncryption/FpeTests.cs` |
| NIST FIPS 203, 204, 205 | ML-KEM, ML-DSA, SLH-DSA | No |
| RFC 8032 | Ed25519 | `Tests/Pqc/Ed25519Tests.cs` |
| NIST SP 800-208, RFC 8554 | HSS/LMS | No |
| NIST SP 800-56C Rev. 2 | Combination of the two secrets of the hybrid envelope | No |
| RFC 9180 | HPKE (`net11.0` only) | No |
| RFC 3161 | Time-stamp requests and tokens | No; `Tests/PdfSigning/PdfTimestampTests.cs` uses an in-process authority |
| RFC 9629 | CMS with an ML-KEM recipient (`net11.0` only) | No |

Source of the list: `AGENTS.md` ("Layout", "Conventions and invariants") and
the test files named. "No" means that no test with published vectors was found;
the algorithm then comes from the .NET runtime or from Bouncy Castle and is
checked by round-trip, tamper and cross-implementation tests only.

## 3. How the documents and the evidence are kept

The periods named in the regulation, for a manufacturer:

| What | Period | Reference |
| --- | --- | --- |
| Technical documentation and EU declaration of conformity | At least 10 years after the product is placed on the market, or the support period, whichever is longer | Art. 13(13) |
| Information and instructions to the user | The same period | Art. 13(18) |
| Each security update | Available for at least 10 years after it is issued, or the rest of the support period, whichever is longer | Art. 13(9) |
| Drawing up and updating of the technical documentation | Before the product is placed on the market; updated at least during the support period | Art. 31(2) |

Each released version is placed on the market on its own date, so the period
runs for each version separately.

Where the material is today:

| Material | Place | What keeps it | Limit |
| --- | --- | --- | --- |
| The documents of this folder, `SECURITY.md`, the workflows and the source | Git repository `DevOnBike/Security` on GitHub; each change is a commit | Git history, on GitHub and in every clone | One hosting provider. A forced push or the deletion of the repository removes the copy on GitHub |
| Evidence of a release (package, checksum, provenance, SBOMs, scan report, test report) | Assets of the GitHub release `v<version>` | The release | One release exists: `v11.2.0` (2026-12-22; corrected on 2027-01-01). A release can be deleted by the account owner |
| Build provenance | GitHub attestation store and the public Sigstore transparency log | Third parties | Not controlled by this repository |
| The released packages (the security updates) | nuget.org | nuget.org | The retention rules of nuget.org were not checked for this file |
| Evidence of runs that are not releases | Artefacts of the workflow run | GitHub | 90 days (`retention-days` in the workflows) |
| Copies of notifications under Art. 14 | A private GitHub repository (owner's decision of 2026-12-22; its name is not recorded here) | The owner | Not set up as far as this repository shows |
| Private advisories and their discussion | GitHub security advisories of the repository | GitHub | Bound to the repository |

Owner's decisions of 2026-12-22 (statements of the owner, not verified):

- **Who keeps the material.** The owner of the business keeps the documents
  and the evidence for the 10 years, also after the support period ends. The
  documents name the role and no person.
- **Second copy.** A mirror of the repository on a second git hosting
  provider, with the release assets.

What is not decided or not in place:

- The mirror is not set up, and no second copy exists today. Not decided:
  which provider, which account, and how the mirror is updated (how often,
  and how the release assets get there).
- Not decided: what happens to the material if the business stops before
  the 10 years end.
- Corrected on 2027-01-01: one release with evidence exists, `v11.2.0`. The
  commit of its tag, `7a10fc7`, holds the documents as they were for that
  version. They were written before the release, so at that commit they
  still say that 11.2.0 is not released; the corrections are in later
  commits of branch `cra-file`, which are not on `master` yet.
- No periodic check that the kept material can still be read and verified
  (for example a yearly `gh attestation verify` of an old package) is defined.

## 4. Simplified format

Art. 33(5) lets microenterprises and small enterprises give the elements of
Annex VII in a simplified format that the Commission specifies. The owner
stated on 2026-12-22 that the owner's business is a microenterprise
([08-reporting-procedure.md](08-reporting-procedure.md), section 3.3). No
published simplified format was found on 2026-12-22: the Commission's page
for small enterprises, `https://digital-strategy.ec.europa.eu/en/policies/cra-msmes`
(last update 23 November 2026), says that the Commission may establish a
simplified technical documentation form and names no act and no date. The
Official Journal itself was not searched. This skeleton follows the full
list of Annex VII.

## 5. When this file is updated

- With each release: section 1 (version) and the rows 1(b), 6 and 8 of
  section 2.
- When a file it links to is added, renamed or removed.
- When a "Missing" or "in part" item is completed.
- When the owner decides an item of section 3.
