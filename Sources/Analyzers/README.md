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
| `HMD004` | a `catch` block that throws a new exception without the caught one; also one that a static method of an exception type makes (`throw MalformedPdfException.InvalidPrev()`, or a call of its `ThrowIf...` in the block), when the type can hold a cause | the library translates exceptions into documented types; without the inner exception the cause is gone |
| `HMD005` | `condition ? value : default` that goes into a nullable value type | `default` is the zero value there and not `null`, so "not set" becomes a real value |
| `HMD006` | a new ordinary `byte[]` (`new byte[n]`, or a call of the platform or of another library that returns one) for a local, field, property, parameter or return value that is a secret by its name (`key`, `secret`, `seed`, `password`, `ikm`, `dek`, `kek` and similar) | the garbage collector moves an ordinary array and leaves the earlier bytes behind, so a wipe clears one copy of two; `SecretBytes` and `SafeByteArray.Create` give a buffer that never moves |
| `HMD007` | a `SafeByteArray`, a `SafeByteSpan` or a `SecretAccess` that is made and that no `using` holds: `new` (also `new(...)` with the type on the left), `SafeByteArray.Create`, `Open()`, a call or a property that gives one, and the `await` of a task that gives one | the first two are structs without a finalizer, so the wipe is the call of `Dispose`; the third is an open read of a secret, and its `Dispose` ends the read. Only `using` makes that call on every path |
| `HMD008` | a `SafeByteArray` in a field, in a property that stores it, or in a parameter, return value or property that a caller of the library sees | each assignment copies the struct, and a copy does not know that another copy was wiped: the key is then zeros, and a cipher takes it without an error |
| `HMD009` | a new ordinary `byte[]` that a secret goes into by its destination: the array of `new SafeByteArray(...)` or `new SafeByteSpan(...)`, of `ISecret.WriteSecretIntoBuffer` and of `secret.Fill(...)` | the same defect as `HMD006`, for an array under a neutral name (`buffer`, `plain`) |
| `HMD010` | a buffer or an open read in a `using` that leaves its method: `return key;` (also as one branch of `?:`, one arm of a `switch` expression, one element of a tuple), `_key = key;` and `_key ??= key;` for a field, a property of this compilation, an indexer, an element of an array that is a member, a `ref` or `out` parameter, and a local that is declared outside the scope of the `using`; the same for its span, a part of the span (`Slice`, a range), and a local that got one of these in its declaration; and `return WorkAsync(key);` in a method that is not `async` (also inside `Task.WhenAll(...)`) | the `using` wipes the array, or ends the read, when the method ends: the caller, the object or the task then works with zeros |
| `HMD011` | a copy of a secret that is open: in a reader of `ProtectedSecret.Expose` (internal), and from the `Span` of a `SecretAccess`. The copies are `ToArray()`, and every method of the platform or of another library that takes the span and returns a `string` (`Convert.ToBase64String`, `Convert.ToHexString`, `Encoding.GetString`, `Base64Url.EncodeToString`, `PemEncoding.WriteString` and the like) | the copy is an ordinary array or a `string` that no code wipes, so the secret stays in memory after the read ends |
| `HMD012` | an `out` parameter in a declaration of this repository: a method, a constructor, an operator, a local function, a delegate type | the variable holds a default also after a failure, and nothing makes the caller read the answer of the call first. A value that can be absent is a nullable return type; several results are one type |
| `HMD013` | a method or a local function with the name `Try...` that does not return `bool` (or a task of `bool`) | the name is the Try pattern of the platform: the caller writes `if (TryX(...))`. A method that returns an object or `null` under that name is read wrongly |
| `HMD014` | a method, an accessor or a local function that returns `null` (the literal, or `default` of a reference type, also in a branch of `?:`, an arm of a `switch` expression and the right side of `??`) and whose return type is not nullable | the caller reads the type and not the body. `T?` makes the compiler ask the caller for the check |
| `HMD015` | a class, a record or a struct whose `[DebuggerDisplay]` holds something else than the name of one private property or field of the type itself (`"{DebuggerDisplay,nq}"`) | the compiler does not read that text: a changed name fails in the debugger only. A private property is ordinary code, and it is the one place to read for what a debugger shows of an object with a secret |
| `HMD016` | `new` of an exception type that this assembly does not declare; not for `ArgumentException` with its derived types and `ObjectDisposedException`, and not for a cause that an exception type gives to another one | the types of `Sources/Main/Exceptions` name the failure in the words of this library and hold the texts. It also finds `throw new("...")`, which is a plain `System.Exception` and looks like something else inside an exception type |
| `HMD017` | an exception type with a constructor that is not private, or with a method that other code can call and that has a `string` parameter with the name `message` or `text` | the texts of an exception are in one file: two places cannot say the same failure in two ways, and a review of what an exception tells an attacker reads one file |
| `HMD018` | a second type in a file (a class, a struct, a record, an enum, an interface, a delegate), a type inside another type, and a file whose name is not the name of its type | a reader finds a type by the name of its file, and a change of one type is a change of one file |
| `HMD019` | an object with `Dispose` that nobody disposes on some path: one that nothing holds (`SHA256.Create().ComputeHash(data)`), a local without `using` that no `finally` disposes, a local that the method gives away after a call that can throw and with no `catch` that disposes it, a new object at each read of a property, and one that leaves as a type without `Dispose` | such an object is a key in the memory of the platform, a hash that has read a secret, a certificate, a stream or an answer of a server; without its owner it stays until the garbage collector runs |
| `HMD020` | an object in a `using` that is in use after its method: returned (also inside a new `StreamReader(stream)`), stored in a member, or given to a task that the method returns without `await` | the caller gets a disposed object; for a task the failure depends on the time. `HMD010` is the same rule for the types of `Primitives/` |
| `HMD021` | a type that makes a disposable object for a member and has no `Dispose`, or whose `Dispose` forgets that member | nobody else can release it; a field that is added later is the usual way to this defect |
| `HMD022` | a method that a caller of the library sees and that disposes what the caller gave it: `using (input)`, `options.Certificate.Dispose()`, and a `using` of a reader or a `CryptoStream` over the stream of the caller without `leaveOpen: true` | the next use of the object by the caller fails, far from the cause |

All twenty-two are errors in `Sources/Main` (`WarningsAsErrors` in `Sources/Main/Main.csproj`). `HMD012` and `HMD013` (the
form of a method) and `HMD015` are errors in the benchmark project too, which switches the other nineteen off (`NoWarn`):
it holds keys in ordinary arrays and does not turn nullable reference types on. The rules do not run over the tests or
over this project (owner's order of 2027-01-02); `TheRules_Should_RunForTheLibraryAndTheBenchmarkOnly` holds that.

`HMD014` is one half of a pair. The other half is the compiler: `Sources/Main` has `<Nullable>enable</Nullable>`, and
a warning of that analysis is an error there. The compiler finds a `null` that goes through a variable; the rule also
finds a `return null;` in a file or project where the analysis is off, and says so.

`HMD007` to `HMD011` are the rules for the types of `Sources/Main/Primitives`. They find those types by their full
names (`SecretTypes.cs`) and do nothing in a compilation that does not have them. They read the code of the library
only: a user of the package does not get them.

`HMD019` to `HMD022` are the rules for `IDisposable` (owner's order of 2027-01-02, after a look at the public analyzers).
The models are [IDisposableAnalyzers](https://github.com/DotNetAnalyzers/IDisposableAnalyzers) (MIT; its rules were read,
and no code was taken) and the .NET rules `CA2000`, `CA2213` and `CA1001`. Both were run over the library on that day.
IDisposableAnalyzers 4.0.8 gave 52 reports and eight .NET rules gave 11. The most frequent ones were the scopes of `AsnWriter`, which
nobody has to dispose, and objects that own their parts on purpose, so the packages are not in the build.

| Public rules | Here |
|---|---|
| `IDISP001`, `IDISP004`, `IDISP005`, `IDISP012`, `IDISP017`, `CA2000` | `HMD019`, which also reads the failure path of a method that gives the object away |
| `IDISP011`, `IDISP013`, a part of `IDISP016` | `HMD020` |
| `IDISP002`, `IDISP006`, `CA2213`, `CA1001` | `HMD021` |
| `IDISP007` | `HMD022`, for the methods that a caller sees, and with `leaveOpen` |
| `IDISP003` (a new value over one that was not disposed), `IDISP008` (a member with objects of two owners), `IDISP014` (one `HttpClient`), `IDISP015` | not taken: no such code in the library, or a question for the review |
| `IDISP009`, `IDISP010`, `IDISP018` to `IDISP026`, `CA1063`, `CA1816` (the form of a `Dispose` with a finalizer) | not taken: the library has one finalizer (`ArraySecretStore`) and one `SafeHandle` (`SecretPages`), too few for a rule |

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
4. Add tests to `Tests/Analyzers/AnalyzersTests.cs` (the rules for the form of a method are in
   `Tests/Analyzers/MethodFormAnalyzersTests.cs`): the shapes that must report, and the correct shapes that look
   like them and must stay silent. Add the class to `EveryRule_Should_HaveItsOwnId_AndBeAnErrorInTheLibrary`; that
   test fails when a rule of this assembly is missing from it or is not an error in the library. A rule about a type
   of the library goes into `Tests/Analyzers/PrimitivesAnalyzersTests.cs`, whose snippets are compiled against the
   built library (`withLibrary: true`): a rule that finds a type by its name is silent after a change of that name,
   and only a test with the type itself fails then.

## How it is wired

- `Sources/Main/Main.csproj` references this project with `OutputItemType="Analyzer"`,
  `ReferenceOutputAssembly="false"` and `PrivateAssets="all"`: the compiler loads the rules, and nothing of this
  project reaches the package.
- `Tests/Tests.csproj` references it as a normal assembly, to run each rule over snippets that it compiles in memory
  (`Tests/Analyzers/AnalyzerHarness.cs`), and not as an analyzer. The benchmark project references it as an analyzer
  only.
- `Operations.cs`, `OrdinaryByteArray.cs`, `SecretTypes.cs`, `ExceptionTypes.cs`, `CaughtException.cs`, `BlockingTypes.cs` and
  `CultureSensitiveTypes.cs`, `Disposables.cs`, `DisposableUse.cs` and `LeavingValues.cs` are shared parts and no rules: the steps through the operation tree, the search for a new
  ordinary `byte[]` (`HMD006` and `HMD009`), the types of the library, what an exception type is, what a `catch` block does
  with its exception, the types of the platform that `HMD002` and `HMD003` need, what makes and what releases a disposable
  object (`HMD019` to `HMD022`), and how a value leaves the scope of its `using` (`HMD010` and `HMD020`).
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
- `HMD007` accepts `using` only. A `try` with `Dispose` in its `finally` is reported; a method that returns its
  buffer is not checked for a wipe on its own failure path; a copy of the struct (`var other = key;`) is not seen.
  A buffer that a method returns through a second local (`var other = key; return other;`) is reported without need.
- `HMD008` does not read a public delegate type, and it does not see a local that a lambda captures. A parameter of
  a primary constructor of a class or a struct is reported also when no member reads it.
- `HMD009` reads a local at its declaration only, one step back. It does not follow a parameter, a field, or an
  array that a method of this compilation made.
- `HMD010` reads the local of the `using`, a conversion of it, its span, a part of the span, and a local that got
  one of these in its declaration (eight steps at most). It does not see a local that gets the value in a later
  assignment (`ReadOnlySpan<byte> span; span = key.Span; return span;`), a lambda that captures the buffer, a task
  that is stored and not returned, an iterator, or an object that got the buffer in its constructor. It does not follow an object that is a local of the method (`holder.Key = key;`,
  `var holder = new Holder { Key = key };`), also when the method then returns or stores that object. A property
  of another library is not reported where it is no indexer: some of them copy (`aes.Key = key`) and the rule
  cannot know which.
- `HMD011` reads a reader that is a lambda or an anonymous method. It does not read a reader that is a method group
  or a delegate in a variable. It does not see a copy by other means (`CopyTo` into an ordinary array, a collection
  expression, a loop). `BitConverter.ToString` takes an array, so the copy that the rule reports there is the
  `ToArray()` before it. A method of this repository that takes the span and returns a `string` is not reported:
  the rule does not read its body.
- `HMD012` reads declarations. A call of a method of the platform with `out var` is not reported
  (`key.TryExportPkcs8PrivateKey(destination, out var written)`). Not reported, because the signature is not ours to
  choose: an `extern` method, an override, an implementation of an interface member, a `Deconstruct` method, and a
  lambda (its delegate type decides). A `ref` parameter is not reported.
- `HMD013` reads the name only: `Try`, then an upper-case letter, a digit or the end. It does not check that a `Try`
  method that returns `bool` reports a failure with `false` and not with an exception.
- `HMD014` reads the `return` statements of one function. It does not follow a variable (`string text = null; return
  text;`); the nullable analysis of the compiler does, where it is on. It does not read a lambda, a value type, a
  `yield return`, or a member whose base declaration is in another assembly.
- `HMD015` reads the attribute on a class, a record and a struct. It does not read it on an enum, a delegate or an
  assembly, which cannot declare the member, or on a property or a field. It does not read what the private member
  gives: that it shows no secret is for the review.
- `HMD004` does not read the two branches of `throw x ? A() : B()`.
- `HMD016` reads `new` with the name of a type, or `throw new(...)`. It does not find `new T()` of a type parameter, or an
  exception that an exception type gives to another method before it throws it. It does not find an exception that a
  method of the platform or of Bouncy Castle raises or makes (`ThrowIfNullOrEmpty`, `Task.FromException` with an exception
  from another place), and it does not decide whether an argument error is the right type for the failure.
- `HMD017` reads names. A `string` parameter with another name that holds a whole text is not found, and neither is a text
  that comes in another type (`FormattableString`) or through a conversion operator.
- `HMD018` reads one file at a time. It does not find two files with parts of one `partial` type, and it wants the plain name
  of the type for each of them (`Name.Part.cs` is reported; no type of this repository has parts). A generic type has
  the name of its file without its parameters. Without a path the name is not compared. It does not read a file that is
  marked as generated.
- `HMD019` takes each call that gives a disposable type as the maker of a new object, and each property as the keeper of an
  old one: that is the convention of the platform. A method that gives the same object to each caller is reported
  without need, and a property of another library that makes an object is not seen. It reads the order of the text and
  not each path, so a local that one branch returns and another one forgets is silent. A constructor that gets the
  object counts as its owner, also when it only reads it, and a lambda that uses it ends the search. A collection of
  disposable objects (`X509Certificate2Collection`) is not disposable itself and is not seen.
- `HMD020` does not see an alias of the local, `using (existing)` over a local of another statement, a task that is stored
  and not returned, or an iterator.
- `HMD021` reads the members of one type, not a static member and not a collection. A `Dispose` of the member anywhere in the
  type is enough: the rule does not check that `Dispose` of the type reaches it. An object from a parameter of the
  constructor has another owner, or one that only the documentation names.
- `HMD022` reads a parameter and the properties of a parameter in the same method. It does not see a field that holds an
  object of the caller, a helper that gets it, or a type that closes its stream and has no `leaveOpen` (`BufferedStream`).
