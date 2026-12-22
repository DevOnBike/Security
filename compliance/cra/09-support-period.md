# 09 Support period

Task T4 of [CRA-TASK.md](CRA-TASK.md). How the support period of
`DevOnBike.Heimdall` is determined. The value is the owner's decision and is
not set yet.

References are to Regulation (EU) 2024/2847, read in the official text on
2026-12-22. This file gives no status against the regulation.

## 1. The value

| Item | Value |
| --- | --- |
| Support period | TODO(owner): length, and the event it starts from |
| End date to publish (at least month and year) | TODO(owner) |
| Versions that receive security fixes | TODO(owner): only the latest version, or also earlier version lines? |
| Type of technical security support offered | TODO(owner): for example security fixes only; paid support, if offered, is a separate matter |

Until these are set, `SECURITY.md` tells users to assume that only the latest
version receives fixes.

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
4. TODO(owner): Will fixes go only into the latest version (see Art. 13(10)
   and its conditions), or also into earlier lines? For a user on `net10.0`,
   moving from 10.0.x to 11.x keeps the same runtime; whether it costs them
   anything else depends on API changes between the lines.
5. TODO(owner): If the answer to 1 is less than five years, what supports
   that (Art. 13(8), third subparagraph)?
6. TODO(owner): Where will the end date be shown? Candidates: `SECURITY.md`,
   the package `README.md` shown on nuget.org, the package description.

## 5. What follows once the value is set

- Write the value and the reasoning (section 4) into this file and into
  `04-technical-documentation.md` (T8).
- Put the end date into `SECURITY.md` and `05-user-information.md` (T8).
- Keep released versions and their release assets available for the time
  Art. 13(9) requires; do not delete releases or unlist fixed versions.
- When a version line leaves support, say so in `SECURITY.md` and mark the
  line as deprecated on nuget.org.
