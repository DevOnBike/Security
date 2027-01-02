# 09 Support period

Task T4 of [CRA-TASK.md](CRA-TASK.md). How the support period of
`DevOnBike.Heimdall` is determined. The value is the owner's decision; the
owner set it on 2026-12-22 and changed it for the 10.x line later that day
(section 1).

References are to Regulation (EU) 2024/2847, read in the official text on
2026-12-22. This file gives no status against the regulation.

## 1. The value

| Item | Value |
| --- | --- |
| Support period | Five years for a major version line, counted from the first release of that line (owner's decision of 2026-12-22). It is applied from the 11.x line on |
| Version lines in support | 11.x only (owner's decision of 2026-12-22, second round of answers). The 10.x and 0.0.x lines are not supported |
| End date, 11.x line | December 2031 (first release 11.0.0 on 2026-12-09) |
| End date, 10.x line | None. The line is not supported. The date first declared, December 2030, is withdrawn (section 1.1) |
| Versions that receive security fixes | The latest version of the 11.x line |
| What users of 10.x and 0.0.x do | Move to 11.2.0 or later, which also targets `net10.0`. Version 11.2.0 is on nuget.org since the evening of 2026-12-22 (corrected on 2027-01-01; the file said "not released") |
| Type of technical security support offered | Security fixes, released as a new version of the package, free of charge. Paid support, if the owner offers it later, is a separate matter |
| Where the end dates are shown | `SECURITY.md` and `README.md` (owner's decision of 2026-12-22) |

The owner set these values while the manufacturer role is not active
(`01-scope-and-role.md`, section 4.9). They are a public statement of intent
to users; they become the support period of Art. 13(8) only if and when the
library is placed on the market.

### 1.1 The 10.x line: what was declared and what replaced it

- First declaration, 2026-12-22: five years for each major line, with the
  10.x line in support until December 2030. `SECURITY.md` and the readme
  files said so on this branch. The branch was merged on 2026-12-22 as one
  commit, after the decision below, so the default branch never showed that
  date (corrected on 2027-01-01; the file said "not merged").
- Owner's decision of 2026-12-22 (second round of answers): the 10.x line is
  not supported. This replaces the first declaration.
- Reason given: no 10.x version has the fixes of HEIM-2026-002
  (`registers/vulnerabilities.md`), and the owner decided not to backport
  them. A 10.0.3 release will not be made.
- What 10.x users get instead: version 11.2.0 or later, free of charge. It
  targets `net10.0` as well as `net11.0` (`Sources/Main/Main.csproj`,
  `TargetFrameworks`).
- Not checked by anyone: how much the public API changed between 10.x and
  11.x. A user who moves may have to change code; no list of the changes
  exists in the repository.
- Owner's action at the release of 11.2.0: mark the 10.x versions as
  deprecated on nuget.org, with 11.2.0 as the alternative. Not done on
  2027-01-01, ten days after the release: the registration entries of
  nuget.org show no deprecation for any version
  (`https://api.nuget.org/v3/registration5-gz-semver2/devonbike.heimdall/index.json`).
- The versions 10.0.0 to 10.0.2 stay on nuget.org and contain the weaknesses
  of HEIM-2026-002 (`02-risk-assessment.md`, row C-1).

Open points on the value:

- **Fit with Art. 13(8) is not confirmed.** The guidance C/2026/6013, points
  128 and 131, says each substantially modified version placed on the market
  needs a declared support period that meets Art. 13(8) when it is placed. A
  period counted from the first release of the line gives a version released
  late in the line less than five years. Whether that is acceptable depends on
  the expected use time and on Art. 13(10); section 4, questions 1 and 5, are
  still open. No advice has been taken on this point.
- **Fit with Art. 13(10) is not checked.** That paragraph lets a manufacturer
  remediate in the latest version only, under conditions: users of earlier
  versions get the latest version free of charge and have no additional cost
  to adjust their environment. The move from 10.x to 11.x is free and needs
  no new runtime, but the cost of changes to the public API was not checked
  (section 1.1). The paragraph is about versions placed on the market; on the
  owner's position none was (`01-scope-and-role.md`, section 4.9).
- **Runtime support ends before the period does.** Read on 2026-12-22:
  Microsoft supports .NET 10 and .NET 11 until November 14, 2028; the 11.x
  line is declared until December 2031. The Bouncy Castle project states no
  support period. How the 11.x line is supported after November 2028 is
  not decided (section 4, questions 2 and 3).

## 2. What the regulation asks

| Topic | Short label | Reference |
| --- | --- | --- |
| Meaning | The period in which the manufacturer must handle vulnerabilities of the product as Annex I, Part II requires | Art. 3(20) |
| How to determine it | It reflects how long the product is expected to be in use. To consider: what users can reasonably expect, the nature and intended purpose of the product, Union law on product lifetimes. May also be considered: support periods of similar products, availability of the operating environment, support periods of integrated third-party components that provide core functions, guidance from ADCO and the Commission | Art. 13(8), second subparagraph |
| Minimum | At least five years; if the product is expected to be in use for a shorter time, that time | Art. 13(8), third subparagraph |
| Documentation | The information used to determine the period goes into the technical documentation | Art. 13(8), fifth subparagraph; Annex VII |
| Updates stay available | Each security update issued in the support period stays available for at least 10 years or the rest of the support period, whichever is longer | Art. 13(9) |
| Several versions | Where later substantially modified versions were placed on the market, vulnerabilities may be remediated in the latest version only, under the conditions of that paragraph (free access to the latest version, no additional cost to adjust the user's environment) | Art. 13(10) |
| Tell the user | The end date, at least month and year, is stated clearly at the time of purchase | Art. 13(19) |
| User information | The type of security support and the end date are part of the information that accompanies the product | Annex II, point 7 |
| Keep the documents | Technical documentation and declaration of conformity: at least 10 years after placing on the market or the support period, whichever is longer | Art. 13(13) |

## 3. Facts from the repository to take into account

| Fact | Value | Source |
| --- | --- | --- |
| Release history | 0.0.1 to 0.0.6 (June to November 2025, `net9.0`); 10.0.0 to 10.0.2 (December 2025 to January 2026, `net10.0`); 11.0.0 and 11.1.0 (December 2026, `net10.0` and `net11.0`) | nuget.org registration index, read 2026-12-22 |
| Pattern so far | The major version follows the .NET version. No fix was released for an earlier line after a newer line appeared. The decision of section 1.1 keeps to this pattern | The same list: no 0.0.x after 10.0.0, no 10.0.x after 11.0.0 |
| Target frameworks of the current line | `net10.0`, `net11.0` | `Sources/Main/Main.csproj` |
| Third-party component with core functions | `BouncyCastle.Cryptography` (one implementation of each algorithm pair) | `Directory.Packages.props`, `AGENTS.md` |
| Platform components | `Microsoft.AspNetCore.DataProtection`, `Microsoft.Extensions.Options`, `System.Security.Cryptography.Pkcs`, one version line per target framework | `Directory.Packages.props` |
| Stored data that outlives a version | Password hashes, ciphertexts, wrapped keys, format-preserving ciphertexts, signed PDF documents | `README.md`; wire formats in `AGENTS.md` |
| Distribution | nuget.org, free of charge, licence MIT; old versions stay downloadable | `Sources/Main/Main.csproj`, nuget.org |

## 4. Questions behind the value, and their state

1. How long is an application that uses this library expected to stay in
   use? Not answered. Stored password hashes and signed documents suggest
   years, not months.
2. Until when are .NET 10 and .NET 11 supported by Microsoft? Read on
   2026-12-22 from Microsoft's support policy page,
   `https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core`:
   .NET 10 is an LTS release (released November 11, 2025) with end of
   support on November 14, 2028; .NET 11 is an STS release (released
   November 10, 2026) with end of support on November 14, 2028. The page
   says that LTS releases are supported for three years and STS releases
   for two. Both dates are about three years before the end date of the
   11.x line (December 2031). A version line of this library cannot
   sensibly be supported longer than the runtime it targets, unless a later
   line also targets that runtime. Not decided: what the support of 11.x
   means after November 2028.
3. What does the Bouncy Castle project state about support for the version
   line in use? Read on 2026-12-22: the security policy of the C# repository
   (`https://github.com/bcgit/bc-csharp/security/policy`) names an
   address for reports and states no supported versions and no support
   period. The readme of the repository (`https://github.com/bcgit/bc-csharp`)
   states no support period either and says that a support contract can be
   bought. The download page (`https://www.bouncycastle.org/download/bouncy-castle-c/`)
   showed no statement on support, but its text was read only in part. So no
   support period of the project is known for `BouncyCastle.Cryptography`.
4. Answered on 2026-12-22, and changed the same day: fixes go into the latest
   version of the 11.x line only. The first answer (fixes for 10.x and 11.x)
   is withdrawn (section 1.1). Whether the conditions of Art. 13(10) hold for
   users of 10.x is not checked (section 1, open points).
5. If the answer to 1 is less than five years, what supports that
   (Art. 13(8), third subparagraph)? Not answered.
6. Answered on 2026-12-22: `SECURITY.md` and `README.md`.

## 5. What follows now that the value is set

- Done: the value is in this file and the end date of 11.x is in
  `SECURITY.md` and `README.md`. Both say that 10.x and 0.0.x are not
  supported.
- Done: the value is in `05-user-information.md`, item 7, and
  `04-technical-documentation.md`, item 4, points to this file.
- Not done on 2027-01-01, owner's action at the release of 11.2.0: mark the
  10.x versions as deprecated on nuget.org (section 1.1). The release itself
  is done: 11.2.0 is on nuget.org since 2026-12-22 (corrected on
  2027-01-01). The next version of the supported line, 11.3.0, holds
  security fixes (register entries HEIM-2027-001 to HEIM-2027-003) and a new
  public class, and is not released.
- Keep released versions and their release assets available for the time
  Art. 13(9) requires; do not delete releases or unlist fixed versions.
- When a version line leaves support, say so in `SECURITY.md` and mark the
  line as deprecated on nuget.org.
