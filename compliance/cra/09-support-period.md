# 09 Support period

Task T4 of [CRA-TASK.md](CRA-TASK.md). How the support period of
`DevOnBike.Heimdall` is determined. The value is the owner's decision; the
owner set it on 2026-12-22 (section 1).

References are to Regulation (EU) 2024/2847, read in the official text on
2026-12-22. This file gives no status against the regulation.

## 1. The value

| Item | Value |
| --- | --- |
| Support period | Five years for each major version line, counted from the first release of that line (owner's decision of 2026-12-22) |
| Version lines in support | 10.x and 11.x, and each later major line. The 0.0.x line is not supported |
| End date, 10.x line | December 2030 (first release 10.0.0 in December 2025) |
| End date, 11.x line | December 2031 (first release 11.0.0 on 2026-12-09) |
| Versions that receive security fixes | The latest version of each supported line |
| Type of technical security support offered | Security fixes, released as a new version of the package, free of charge. Paid support, if the owner offers it later, is a separate matter |
| Where the end dates are shown | `SECURITY.md` and `README.md` (owner's decision of 2026-12-22) |

The owner set these values while the manufacturer role is not active
(`01-scope-and-role.md`, section 4.9). They are a public statement of intent
to users; they become the support period of Art. 13(8) only if and when the
library is placed on the market.

Open points on the value:

- **The 10.x line is behind.** The fixes of 11.2.0 for the password hashers
  and `EmailFpe` (`registers/vulnerabilities.md`, HEIM-2026-002) are not in
  10.0.x. Supporting 10.x means a 10.0.3 release with those fixes. That is
  product work and needs the owner's separate go-ahead. Until it is released,
  `SECURITY.md` says so.
- **Fit with Art. 13(8) is not confirmed.** The guidance C/2026/6013, points
  128 and 131, says each substantially modified version placed on the market
  needs a declared support period that meets Art. 13(8) when it is placed. A
  period counted from the first release of the line gives a version released
  late in the line less than five years. Whether that is acceptable depends on
  the expected use time and on Art. 13(10); section 4, questions 1 and 5, are
  still open. TODO(owner): take advice before the manufacturer role starts.
- **Runtime support was not compared.** Section 4, questions 2 and 3.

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
| Pattern so far | The major version follows the .NET version. No fix was released for an earlier line after a newer line appeared | The same list: no 0.0.x after 10.0.0, no 10.0.x after 11.0.0 |
| Target frameworks of the current line | `net10.0`, `net11.0` | `Sources/Main/Main.csproj` |
| Third-party component with core functions | `BouncyCastle.Cryptography` (one implementation of each algorithm pair) | `Directory.Packages.props`, `AGENTS.md` |
| Platform components | `Microsoft.AspNetCore.DataProtection`, `Microsoft.Extensions.Options`, `System.Security.Cryptography.Pkcs`, one version line per target framework | `Directory.Packages.props` |
| Stored data that outlives a version | Password hashes, ciphertexts, wrapped keys, format-preserving ciphertexts, signed PDF documents | `README.md`; wire formats in `AGENTS.md` |
| Distribution | nuget.org, free of charge, licence MIT; old versions stay downloadable | `Sources/Main/Main.csproj`, nuget.org |

## 4. Questions the owner must answer to set the value

1. TODO(owner): How long is an application that uses this library expected to
   stay in use? Stored password hashes and signed documents suggest years, not
   months.
2. TODO(owner): Until when are .NET 10 and .NET 11 supported by Microsoft?
   Take the dates from Microsoft's published support policy and record them
   here with the date they were read. A version line of this library cannot
   sensibly be supported longer than the runtime it targets, unless a later
   line also targets that runtime.
3. TODO(owner): What does the Bouncy Castle project state about support for
   the version line in use?
4. Answered on 2026-12-22: fixes go into the latest version of each supported
   line (10.x and 11.x), not only into the newest line. Art. 13(10) and its
   conditions are therefore not relied on between those two lines.
5. TODO(owner): If the answer to 1 is less than five years, what supports
   that (Art. 13(8), third subparagraph)?
6. Answered on 2026-12-22: `SECURITY.md` and `README.md`.

## 5. What follows now that the value is set

- Done: the value is in this file and the end dates are in `SECURITY.md` and
  `README.md`.
- Write the value and the reasoning (section 4) into
  `04-technical-documentation.md` and `05-user-information.md` (T8).
- Release 10.0.3 with the fixes of HEIM-2026-002, after the owner's go-ahead.
- Keep released versions and their release assets available for the time
  Art. 13(9) requires; do not delete releases or unlist fixed versions.
- When a version line leaves support, say so in `SECURITY.md` and mark the
  line as deprecated on nuget.org.
