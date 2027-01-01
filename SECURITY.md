# Security policy

`DevOnBike.Heimdall` is a library of security building blocks. A defect in it can weaken the applications that
use it, so reports are welcome and are handled in private until a fix is released.

## Reporting a vulnerability

Report it privately through GitHub. This is the preferred channel, because it is private and tracked:

**<https://github.com/DevOnBike/Security/security/advisories/new>**
(repository page, tab "Security", button "Report a vulnerability").

Second contact, for reports and for questions: **<devonbike@gmail.com>**. E-mail is not encrypted. Send no
exploit details in the first message: say which part of the library is concerned, and ask for the private form
or for another channel.

Do **not** open a public issue, pull request or discussion for a suspected vulnerability.

Please include:

- the package version and the target framework (`net10.0` or `net11.0`);
- the class or interface concerned (for example `IPdfSignatureValidator`, `Argon2idPasswordHasher`);
- what an attacker can do, and what the attacker must control (a file, a stored record, a key, a network position);
- the smallest input or code that shows it. For a document or a record, code that builds it is better than the
  file itself. Do not send real documents, keys or personal data.

## What happens next

1. The report is acknowledged in the advisory thread. Target: 3 working days. A report that arrives by e-mail is
   answered by e-mail and then moved to a private advisory.
2. The report is confirmed or declined, with the reason. Target: 10 working days from the report.
3. A fix is prepared in private, with a test that fails without it. Targets from the decision: 7 days for
   critical severity, 30 days for high, 90 days for medium; low severity goes into the next regular release.
4. A new version is published on nuget.org.
5. A GitHub security advisory is published with the affected versions, the impact, the severity and the fixed
   version. The reporter is credited unless they ask not to be. Publication is at the latest 90 days after the
   report was confirmed.

These times are targets, not promises: one maintainer handles every report.

The full process and the coordinated disclosure policy:
[compliance/cra/07-vulnerability-handling.md](compliance/cra/07-vulnerability-handling.md).

We will not take legal action against a person who reports a vulnerability in good faith and keeps to that
policy: report in private, do not publish details before the advisory, do not access data that is not yours,
and test only against your own systems. No reward is offered for reports.

## Supported versions

Security fixes are released as a new version of the package, free of charge, on nuget.org. Only the 11.x line
receives them: until December 2031, which is five years from its first release. They go into the latest version
of the line.

| Version line | Security fixes until | Note |
| --- | --- | --- |
| 11.x | December 2031 | Use the latest 11.x version. Version 11.2.0 holds the hardening of the PDF code, the password hashers and `EmailFpe` |
| 10.x | Not supported | No 10.x version contains the hardening of the password hashers and `EmailFpe`, and none will be released. Move to 11.2.0 or later, which also targets `net10.0` |
| 0.0.x | Not supported | Move to 11.2.0 or later |

Version 11.2.0 was released on 2026-12-22. The 10.x versions are to be marked as deprecated on nuget.org; on
2027-01-01 they are not marked yet. How much the public API changed between 10.x and 11.x has not been checked,
so plan time to adapt your code when you move.

How these dates were set: [compliance/cra/09-support-period.md](compliance/cra/09-support-period.md).

## Scope

In scope: the code of this repository as published in the `DevOnBike.Heimdall` package.

Out of scope here, but still worth a note to us: vulnerabilities in the .NET runtime or in a dependency (for
example Bouncy Castle). Report those to their maintainers; tell us when this library makes them reachable.

## Checking a release

Each release made with the current pipeline carries its SBOM, test report, dependency scan and build
provenance: see [compliance/cra/evidence/README.md](compliance/cra/evidence/README.md).
