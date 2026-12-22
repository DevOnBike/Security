---
name: nuget-update
description: Check and update the NuGet packages of this solution with the dotnet CLI under Central Package Management — outdated, vulnerable and deprecated packages, where a version may be edited (Directory.Packages.props only), the per-target-framework versions of the Microsoft packages, and what to run after a bump. Use for "update the packages", "are there new NuGets", a Dependabot pull request, or a vulnerability advisory.
---

# Updating packages

## How versions work here

- `Directory.Packages.props` is the only place with versions (`ManagePackageVersionsCentrally`). A
  `PackageReference` in a project file never has `Version=`.
- The library targets `net10.0` and `net11.0`. Packages that belong to a framework line
  (`Microsoft.AspNetCore.DataProtection`, `Microsoft.Extensions.Options`,
  `System.Security.Cryptography.Pkcs`) are versioned **per target framework**: the 10.0.x line for
  `net10.0`, the 11.0.x line for `net11.0`. One 11.x version for both would make every .NET 10 application
  that installs `DevOnBike.Heimdall` pull the 11.x line.
- Everything referenced by `Sources/Main/Main.csproj` becomes a dependency of the published package. Test and
  benchmark packages do not.

## Look

```bash
dotnet list Security.sln package --outdated
dotnet list Security.sln package --outdated --include-transitive
dotnet list Security.sln package --vulnerable --include-transitive
dotnet list Security.sln package --deprecated
```

For the survey with release notes and a verdict per package, use the `packages-update` agent.

## Change

1. Edit the `Version` in `Directory.Packages.props`. For a per-framework package, update the group of each
   framework to the latest patch of **its own** line.
2. `dotnet restore Security.sln`, then `dotnet build Security.sln -c Release`. New warnings (obsolete APIs,
   `NU1510` pruning notes, `NU190x` vulnerability notes) are findings; read them.
3. `dotnet test Tests/Tests.csproj` on both frameworks.
4. Check what the package will declare:

   ```bash
   dotnet pack Sources/Main/Main.csproj -c Release --no-build -o <scratch-dir>
   ```

   Open the `.nuspec` inside the `.nupkg` and read the dependency group of each target framework. The
   `net10.0` group must not contain an 11.x Microsoft package. A package missing from the `net11.0` group may
   be part of the framework there; that is expected.

## Extra care

| Package | Why |
| --- | --- |
| `BouncyCastle.Cryptography` | It is one half of every algorithm pair. After a bump the known-answer tests and every `Implementations_Compare_ShouldWork` test must pass, and obsolete-API warnings must be resolved, not suppressed |
| `System.Security.Cryptography.Pkcs` | CMS encoding for PDF signing; the signer comparison test and the validator tests guard it |
| `QuestPDF` (tests only) | Produces the documents the PDF tests sign; a new version can change the PDF structure the parser meets |
| `xunit`, `Microsoft.NET.Test.Sdk`, `coverlet.collector` | Test discovery and coverage in CI; check that the test count did not drop |

## Do not

- Put a version into a project file to "fix" a conflict.
- Move a framework-line package of `net10.0` to 11.x.
- Take a pre-release version of a library dependency without the owner's decision.
- Report "updated" without the test counts of both frameworks and the dependency groups of the packed
  `.nuspec`.
