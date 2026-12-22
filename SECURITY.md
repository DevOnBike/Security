# Security policy

`DevOnBike.Heimdall` is a library of security building blocks. A defect in it can weaken the applications that
use it, so reports are welcome and are handled in private until a fix is released.

## Reporting a vulnerability

Report it privately through GitHub:

**<https://github.com/DevOnBike/Security/security/advisories/new>**
(repository page, tab "Security", button "Report a vulnerability").

Do **not** open a public issue, pull request or discussion for a suspected vulnerability.

Please include:

- the package version and the target framework (`net10.0` or `net11.0`);
- the class or interface concerned (for example `IPdfSignatureValidator`, `Argon2idPasswordHasher`);
- what an attacker can do, and what the attacker must control (a file, a stored record, a key, a network position);
- the smallest input or code that shows it. For a document or a record, code that builds it is better than the
  file itself. Do not send real documents, keys or personal data.

## What happens next

1. The report is confirmed or declined, with the reason, in the advisory thread.
2. A fix is prepared in private, with a test that fails without it.
3. A new version is published on nuget.org.
4. A GitHub security advisory is published with the affected versions, the impact, the severity and the fixed
   version. The reporter is credited unless they ask not to be.

The full process and the coordinated disclosure policy:
[compliance/cra/07-vulnerability-handling.md](compliance/cra/07-vulnerability-handling.md).

Response times and an e-mail contact are not set yet; they are open questions for the owner in that file.

## Supported versions

Security fixes are released as a new version of the package. Which older versions receive fixes, and until
when, is not decided yet: see [compliance/cra/09-support-period.md](compliance/cra/09-support-period.md). Until
it is, assume that only the latest version on nuget.org receives fixes.

## Scope

In scope: the code of this repository as published in the `DevOnBike.Heimdall` package.

Out of scope here, but still worth a note to us: vulnerabilities in the .NET runtime or in a dependency (for
example Bouncy Castle). Report those to their maintainers; tell us when this library makes them reachable.

## Checking a release

Each release made with the current pipeline carries its SBOM, test report, dependency scan and build
provenance: see [compliance/cra/evidence/README.md](compliance/cra/evidence/README.md).
