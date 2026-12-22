---
description: Full gate — build the solution for both target frameworks, then run the whole test suite
argument-hint: "[net10.0|net11.0]  (optional: test a single framework while iterating)"
allowed-tools: Bash(dotnet build:*), Bash(dotnet test:*)
---

Run the standard gate for this repository and report the result faithfully.

1. Build everything in Release, both target frameworks:

   ```bash
   dotnet build Security.sln -c Release --nologo
   ```

   The build must finish without errors and without **new** warnings. List any warning with its code and file.

2. Run the tests. With no argument, run both frameworks; with `$ARGUMENTS` set to `net10.0` or `net11.0`,
   run only that one:

   ```bash
   dotnet test Tests/Tests.csproj -c Release --no-build --nologo            # both frameworks
   dotnet test Tests/Tests.csproj -c Release --no-build --nologo -f net10.0  # one framework
   ```

3. Report, per target framework: passed, failed, skipped, duration. For a failure give the test name, the
   assertion message and the first stack frame inside `Sources/Main` or `Tests`.

Rules:

- A single-framework run is not the gate. Say so in the report when an argument was given.
- Do not rerun a failing test until it passes and then report green. A test that fails once and passes on a
  rerun is flaky; report it as such.
- Do not change code to make the gate pass as part of this command. Report and stop.
