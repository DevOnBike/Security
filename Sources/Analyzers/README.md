# Analyzers

Rules for the C# compiler that belong to this repository. They run in each build of the library and in the IDE, read
the code of `Sources/Main`, and stop the build when they find a shape that is a defect in a library of this kind.

This project is build-time tooling. It is not published, it is not a dependency of the `DevOnBike.Heimdall` package,
and it does not appear in the SBOM of the package.

## The rules

| Rule | Finds | Why it matters here |
|---|---|---|
| `HMD001` | an `async void` method, local function or lambda | the exception has no task to surface in and ends the process of the caller |
| `HMD002` | a thread that blocks on a task (`.Wait()`, `.Result`, `.GetAwaiter().GetResult()`, `Task.WaitAll`, `Task.WaitAny`) | a library cannot know the context of its caller; the caller hangs with no exception |
| `HMD003` | an interpolated string that depends on the culture of the machine | a PDF object, a stored record or the input of a hash gets a decimal comma on a machine with another culture |
| `HMD004` | a `catch` block that throws a new exception without the caught one | the library translates exceptions into documented types; without the inner exception the cause is gone |
| `HMD005` | `condition ? value : default` that goes into a nullable value type | `default` is the zero value there and not `null`, so "not set" becomes a real value |
| `HMD006` | a new ordinary `byte[]` (`new byte[n]`, or a call of the platform or of another library that returns one) for a local, field, property, parameter or return value that is a secret by its name (`key`, `secret`, `seed`, `password`, `ikm`, `dek`, `kek` and similar) | the garbage collector moves an ordinary array and leaves the earlier bytes behind, so a wipe clears one copy of two; `SecretBytes` and `SafeByteArray.Create` give a buffer that never moves |

All six are errors in `Sources/Main` (`WarningsAsErrors` in `Sources/Main/Main.csproj`). The tests and the benchmark
project are not analysed.

## When a rule reports your code

1. Read the summary of the rule in its source file. Correct the code: this is the answer in almost every case.
2. When the code is right and the rule cannot know it, write a pragma around the smallest part, with the reason:

   ```csharp
   #pragma warning disable HMD004 // the text of the inner exception would tell which check failed
   throw new CryptographicException("The input is not valid.");
   #pragma warning restore HMD004
   ```

3. When the rule itself is wrong, correct the rule and add your code as a silent case to the tests.

## Add a rule

1. Add one analyzer class here, with the next free `HMD` number, `ConfigureGeneratedCodeAnalysis(None)` and
   `EnableConcurrentExecution()`. Compare symbols (`GetTypeByMetadataName`, `SymbolEqualityComparer`), not the text of
   a type name.
2. Add a row to `AnalyzerReleases.Unshipped.md` and to the table above.
3. Add the number to `WarningsAsErrors` in `Sources/Main/Main.csproj`.
4. Add tests to `Tests/Analyzers/AnalyzersTests.cs`: the shapes that must report, and the correct shapes that look
   like them and must stay silent. Add the class to `EveryRule_Should_HaveItsOwnId_AndBeAnErrorInTheLibrary`; that
   test fails when a rule of this assembly is missing from it or is not an error in the library.

## How it is wired

- `Sources/Main/Main.csproj` references this project with `OutputItemType="Analyzer"`,
  `ReferenceOutputAssembly="false"` and `PrivateAssets="all"`: the compiler loads the rules, and nothing of this
  project reaches the package.
- `Tests/Tests.csproj` references it as a normal assembly and runs each rule over snippets that it compiles in memory
  (`Tests/Analyzers/AnalyzerHarness.cs`).
- The versions of `Microsoft.CodeAnalysis.CSharp` and `Microsoft.CodeAnalysis.Analyzers` are in
  `Directory.Packages.props`. They must not be newer than the compiler of the oldest SDK that builds the repository.
  When they are, the compiler refuses the whole analyzer with `CS9057` and every rule is silent. Dependabot does not
  raise them for that reason (`.github/dependabot.yml`).

## Limits

- A rule reads one compilation. It does not follow a value through a call to another method.
- `HMD002` reports a read of `Result` also where the task is known to be complete; that place takes a pragma.
- `HMD003` does not see a value that was rendered before the hole (`value.ToString("F2")`); the .NET rule CA1305 is
  the one for that shape, and it is not switched on in this repository.
- `HMD004` counts the caught exception as kept when the block gives it to any call. It does not check that the call
  stores it.
- `HMD006` works by name. A secret under a neutral name (`buffer`, `output`) passes, and so does an array that a
  local with a neutral name receives before a method returns it. A call of a method of this repository and a call
  through a delegate are not reported. Also not reported: a deconstruction, `yield return`, an element of an array
  as the target (`_keys[0] = ...`), a property of another library (`aes.Key`), a span over a new array
  (`new byte[32].AsSpan()`), a name that joins a secret with a word of the other list (`keyAndNonce`), and a name
  without word boundaries (`MASTERKEY`). Reported without need: a method that passes an existing array through
  (`Interlocked.Exchange`), and a new array for a parameter `key` of a collection (`ContainsKey(span.ToArray())`). For an array that the platform or another library made, the shape that the
  rule accepts is `SecretBytes.Own(call())`. `Tests/SecretWipeTests.cs` covers the other half: it reads every buffer
  that does come from `SecretBytes` or `SafeByteArray.Create` after each operation.
