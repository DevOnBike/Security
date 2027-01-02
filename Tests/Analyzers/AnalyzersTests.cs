using System.Xml.Linq;
using DevOnBike.Heimdall.Analyzers;
using Microsoft.CodeAnalysis.Diagnostics;

namespace DevOnBike.Security.Tests.Analyzers
{
    /// <summary>
    /// The rules of <c>Sources/Analyzers</c> (HMD001 - HMD006; HMD007 - HMD011 are in
    /// <see cref="PrimitivesAnalyzersTests"/>, HMD012 - HMD014 in <see cref="MethodFormAnalyzersTests"/>, HMD015 in
    /// <see cref="DebuggerDisplayAnalyzerTests"/>, HMD016 and HMD017 in <see cref="ExceptionAnalyzersTests"/>, HMD018 in
    /// <see cref="OneTypePerFileAnalyzerTests"/>, HMD019 - HMD022 in <see cref="DisposableAnalyzersTests"/>) against small snippets: each rule must report the wrong shape, and must stay silent on the correct shape that looks like it.
    /// </summary>
    public sealed class AnalyzersTests
    {
        private const string Prelude = @"
using System;
using System.Threading;
using System.Threading.Tasks;

public class Outcome { public int Result { get; set; } }
";

        [Theory]
        [InlineData("public class C { public async void Run() { await Task.Yield(); } }")]
        [InlineData("public class C { public void Run() { Action a = async () => await Task.Yield(); a(); } }")]
        [InlineData("public class C { public void Run() { Action<int> a = async x => await Task.Yield(); a(1); } }")]
        [InlineData("public class C { public void Run() { Action a = async delegate { await Task.Yield(); }; a(); } }")]
        [InlineData("public class C { public void Run() { async void Local() { await Task.Yield(); } Local(); } }")]
        public async Task AsyncVoid_Should_Report_WhenNoTaskHoldsTheException(string type)
        {
            // Act
            var ids = await RunAsync(new AsyncVoidAnalyzer(), Prelude + type);

            // Assert
            Assert.Equal(["HMD001"], ids);
        }

        [Theory]
        [InlineData("public class C { public async Task RunAsync() { await Task.Yield(); } }")]
        [InlineData("public class C { public void Run() { } }")]
        [InlineData("public class C { public Task RunAsync() { return Task.Run(async () => await Task.Yield()); } }")]
        [InlineData("public class C { public async Task RunAsync() { async Task Local() { await Task.Yield(); } await Local(); } }")]
        public async Task AsyncVoid_Should_ReportNothing_WhenATaskIsReturned(string type)
        {
            // Act
            var ids = await RunAsync(new AsyncVoidAnalyzer(), Prelude + type);

            // Assert
            Assert.Empty(ids);
        }

        [Theory]
        [InlineData("Work().GetAwaiter().GetResult();")]
        [InlineData("var n = Number().Result;")]
        [InlineData("Work().Wait();")]
        [InlineData("Work().Wait(100);")]
        [InlineData("Valued().GetAwaiter().GetResult();")]
        [InlineData("var n = ValuedNumber().Result;")]
        // the shapes that a check of the text of the call does not see
        [InlineData("Work().ConfigureAwait(false).GetAwaiter().GetResult();")]
        [InlineData("var n = Number().ConfigureAwait(false).GetAwaiter().GetResult();")]
        [InlineData("Valued().ConfigureAwait(false).GetAwaiter().GetResult();")]
        [InlineData("var awaiter = Work().GetAwaiter(); awaiter.GetResult();")]
        [InlineData("var pending = Work(); pending?.Wait();")]
        [InlineData("var pending = Number(); var n = pending?.Result;")]
        [InlineData("Task.WaitAll(Work(), Work());")]
        [InlineData("Task.WaitAny(Work(), Work());")]
        [InlineData("Derived().Wait();")]
        public async Task SyncOverAsync_Should_Report_WhenCodeBlocksOnATask(string statement)
        {
            // Arrange
            var source = Blocking(statement);

            // Act
            var ids = await RunAsync(new SyncOverAsyncAnalyzer(), source);

            // Assert
            Assert.Equal(["HMD002"], ids);
        }

        [Theory]
        [InlineData("gate.Wait();")]
        [InlineData("var v = outcome.Result;")]
        [InlineData("var v = other.GetResult();")]
        [InlineData("var name = nameof(Task<int>.Result);")]
        [InlineData("var pending = Number(); var name = nameof(pending.Result);")]
        [InlineData("var pending = Work(); var done = pending.IsCompleted;")]
        public async Task SyncOverAsync_Should_ReportNothing_WhenNothingBlocksOnATask(string statement)
        {
            // Arrange
            var source = Blocking(statement);

            // Act
            var ids = await RunAsync(new SyncOverAsyncAnalyzer(), source);

            // Assert
            Assert.Empty(ids);
        }

        [Fact]
        public async Task SyncOverAsync_Should_ReportNothing_WhenTheTaskIsAwaited()
        {
            // Arrange
            var source = Prelude + "public class C { public async Task<int> RunAsync(Task<int> pending) { await Task.Yield(); return await pending.ConfigureAwait(false); } }";

            // Act
            var ids = await RunAsync(new SyncOverAsyncAnalyzer(), source);

            // Assert
            Assert.Empty(ids);
        }

        [Theory]
        [InlineData("var s = $\"{amount}\";")]
        [InlineData("var s = $\"{amount:F2}\";")]
        [InlineData("var s = $\"{ratio:P0}\";")]
        [InlineData("var s = $\"{single}\";")]
        [InlineData("var s = $\"{maybe}\";")]
        [InlineData("var s = $\"{when}\";")]
        [InlineData("var s = $\"{when:d}\";")]
        [InlineData("var s = $\"{offset:G}\";")]
        [InlineData("var s = $\"{day}\";")]
        [InlineData("var s = $\"{hour:t}\";")]
        [InlineData("var s = $\"{span:g}\";")]
        [InlineData("var s = $\"{count:N0}\";")]
        [InlineData("var s = $\"{count:#,##0}\";")]
        [InlineData("var s = $\"{count,8:N0}\";")]
        [InlineData("builder.Append($\"{amount}\");")]
        [InlineData("builder.AppendLine($\"{amount,10:F2}\");")]
        [InlineData("var s = string.Format(CultureInfo.InvariantCulture, $\"{amount:F2}\");")]
        [InlineData("throw new InvalidOperationException($\"{amount}\");")]
        // the shape of a PDF rectangle
        [InlineData("var s = $\"/Rect [{ratio} {ratio} {ratio} {ratio}]\";")]
        public async Task CultureSensitiveInterpolation_Should_Report_WhenAHoleUsesTheAmbientCulture(string statement)
        {
            // Arrange
            var source = Interpolation(statement);

            // Act
            var ids = await RunAsync(new CultureSensitiveInterpolationAnalyzer(), source);

            // Assert
            Assert.Equal(["HMD003"], ids);
        }

        [Theory]
        [InlineData("var s = $\"{amount}\" + $\"{ratio}\";", "2 value(s)", "first: decimal")]
        [InlineData("var s = $\"{name}: {ratio:F1} / {amount}\" + \" - \" + $\"{when}\";", "3 value(s)", "first: double")]
        [InlineData("builder.Append($\"{maybe}\" + $\"{when}\");", "2 value(s)", "first: decimal?")]
        public async Task CultureSensitiveInterpolation_Should_ReportOnce_WhenTheExpressionHasSeveralHoles(
            string statement, string count, string first)
        {
            // Arrange
            var source = Interpolation(statement);

            // Act
            var messages = await AnalyzerHarness.RunMessagesAsync(new CultureSensitiveInterpolationAnalyzer(), source);

            // Assert: one report per expression, because one edit corrects it
            var message = Assert.Single(messages);
            Assert.Contains(count, message);
            Assert.Contains(first, message);
        }

        [Theory]
        // types and formats that give the same text in every culture
        [InlineData("var s = $\"{name} {count} {flag} {id}\";")]
        [InlineData("var s = $\"{count:D5} {count:X8} {kind}\";")]
        // the formats of an enum give the name or the number
        [InlineData("var s = $\"{kind:G} {kind:F} {kind:D}\";")]
        [InlineData("var s = $\"{when:o} {when:s} {when:u} {when:R} {offset:O}\";")]
        [InlineData("var s = $\"{day:o} {hour:R}\";")]
        [InlineData("var s = $\"{span} {span:c}\";")]
        // the value is rendered before the hole: the hole is a string
        [InlineData("var s = $\"{amount.ToString(\"F2\", CultureInfo.InvariantCulture)}\";")]
        public async Task CultureSensitiveInterpolation_Should_ReportNothing_WhenNoHoleDependsOnTheCulture(string statement)
        {
            // Arrange
            var source = Interpolation(statement);

            // Act
            var ids = await RunAsync(new CultureSensitiveInterpolationAnalyzer(), source);

            // Assert
            Assert.Empty(ids);
        }

        [Theory]
        [InlineData("var s = string.Create(CultureInfo.InvariantCulture, $\"{amount:F2} {when}\");")]
        [InlineData("var s = string.Create(CultureInfo.CurrentCulture, $\"{amount:F2}\");")]
        [InlineData("builder.Append(CultureInfo.InvariantCulture, $\"{amount}\");")]
        [InlineData("builder.AppendLine(CultureInfo.InvariantCulture, $\"{amount}\" + $\"{ratio}\");")]
        [InlineData("FormattableString f = $\"{amount}\"; var s = f.ToString(CultureInfo.InvariantCulture);")]
        [InlineData("IFormattable f = $\"{amount}\"; var s = f.ToString(null, CultureInfo.InvariantCulture);")]
        [InlineData("var s = FormattableString.Invariant($\"{amount} {when}\");")]
        public async Task CultureSensitiveInterpolation_Should_ReportNothing_WhenTheCallerChoosesTheProvider(string statement)
        {
            // Arrange
            var source = Interpolation(statement);

            // Act
            var ids = await RunAsync(new CultureSensitiveInterpolationAnalyzer(), source);

            // Assert
            Assert.Empty(ids);
        }

        [Theory]
        [InlineData("catch (Exception) { throw new InvalidOperationException(\"failed\"); }")]
        [InlineData("catch { throw new InvalidOperationException(\"failed\"); }")]
        [InlineData("catch (FormatException) { throw new System.Security.Cryptography.CryptographicException(\"failed\"); }")]
        // one member of the exception is not the exception
        [InlineData("catch (Exception e) { throw new InvalidOperationException(e.Message); }")]
        [InlineData("catch (Exception e) { throw new InvalidOperationException(e?.Message); }")]
        [InlineData("catch (Exception e) { throw new InvalidOperationException(e.GetType().Name); }")]
        // the `throw;` helps the other branch only
        [InlineData("catch (Exception e) { if (e is TimeoutException) { throw new InvalidOperationException(\"failed\"); } throw; }")]
        public async Task LostCause_Should_Report_WhenTheNewExceptionHasNoCause(string handler)
        {
            // Arrange
            var source = Handling(handler);

            // Act
            var ids = await RunAsync(new LostCauseAnalyzer(), source);

            // Assert
            Assert.Equal(["HMD004"], ids);
        }

        [Theory]
        [InlineData("catch (Exception e) { throw new InvalidOperationException(\"failed\", e); }")]
        [InlineData("catch (Exception e) when (e is not OutOfMemoryException) { throw new System.Security.Cryptography.CryptographicException(\"failed\", e); }")]
        [InlineData("catch (Exception e) { Console.WriteLine(e); throw new InvalidOperationException(\"failed\"); }")]
        [InlineData("catch (Exception e) { throw new InvalidOperationException(e.ToString()); }")]
        [InlineData("catch (Exception e) { throw new InvalidOperationException(e?.ToString()); }")]
        [InlineData("catch (Exception) { throw; }")]
        [InlineData("catch (Exception) { }")]
        // the new type cannot hold a cause
        [InlineData("catch (Exception) { throw new NoCauseException(); }")]
        public async Task LostCause_Should_ReportNothing_WhenTheCauseIsKept(string handler)
        {
            // Arrange
            var source = Handling(handler);

            // Act
            var ids = await RunAsync(new LostCauseAnalyzer(), source);

            // Assert
            Assert.Empty(ids);
        }

        [Theory]
        [InlineData("public Guid? Get(bool isOk, Guid value) { return isOk ? value : default; }")]
        [InlineData("public int? Get(bool isOk, int value) { return isOk ? default : value; }")]
        [InlineData("public DateTimeOffset? Get(bool isOk, DateTimeOffset value) { return isOk ? value : default; }")]
        [InlineData("public int? Get(int kind) { int? result = kind switch { 1 => 5, _ => default }; return result; }")]
        public async Task NullableDefault_Should_Report_WhenDefaultIsNotNull(string method)
        {
            // Act
            var ids = await RunAsync(new NullableDefaultAnalyzer(), Prelude + "public class C { " + method + " }");

            // Assert
            Assert.Equal(["HMD005"], ids);
        }

        [Theory]
        [InlineData("public Guid? Get(bool isOk, Guid value) { return isOk ? value : null; }")]
        [InlineData("public Guid? Get(bool isOk, Guid? value) { return isOk ? value : default; }")]
        [InlineData("public Guid? Get(bool isOk, Guid value) { return isOk ? value : default(Guid); }")]
        [InlineData("public Guid Get(bool isOk, Guid value) { return isOk ? value : default; }")]
        [InlineData("public string Get(bool isOk, string value) { return isOk ? value : default; }")]
        [InlineData("public Guid? Get() { return default; }")]
        public async Task NullableDefault_Should_ReportNothing_WhenDefaultIsWhatItLooksLike(string method)
        {
            // Act
            var ids = await RunAsync(new NullableDefaultAnalyzer(), Prelude + "public class C { " + method + " }");

            // Assert
            Assert.Empty(ids);
        }

        [Theory]
        // each source of a new ordinary array
        [InlineData("var key = new byte[32];")]
        [InlineData("byte[] sharedSecret = new byte[n];")]
        [InlineData("var seed = span.ToArray();")]
        [InlineData("var keyCopy = (byte[])data.Clone();")]
        [InlineData("var passwordBytes = Encoding.UTF8.GetBytes(text);")]
        [InlineData("var ikm = GC.AllocateUninitializedArray<byte>(n);")]
        [InlineData("var kek = GC.AllocateArray<byte>(n, pinned: false);")]
        [InlineData("var dek = GC.AllocateArray<byte>(n, pinned: flag);")]
        // every array that the platform returns is an ordinary one
        [InlineData("var key = RandomNumberGenerator.GetBytes(32);")]
        [InlineData("var seed = Convert.FromBase64String(text);")]
        [InlineData("var secretBytes = BitConverter.GetBytes(n);")]
        [InlineData("using var ec = ECDsa.Create(); var privateKey = ec.ExportPkcs8PrivateKey();")]
        // the shapes that are not a plain call
        [InlineData("byte[] key = [.. span];")]
        [InlineData("byte[] seed = [1, 2, 3];")]
        [InlineData("var key = data[..16];")]
        [InlineData("var key = list?.ToArray();")]
        // each place that can receive it
        [InlineData("byte[] key; key = new byte[32];")]
        [InlineData("(byte[] PublicKey, byte[] PrivateKey) pair = (data, span.ToArray());")]
        [InlineData("_key = span.ToArray();")]
        [InlineData("Secret = new byte[32];")]
        [InlineData("byte[] key = null; key ??= new byte[32];")]
        [InlineData("var holder = new Holder { Key = new byte[32] };")]
        [InlineData("var engine = new Engine(span.ToArray());")]
        // behind a conversion, in brackets, in one branch
        [InlineData("ReadOnlySpan<byte> key = new byte[32];")]
        [InlineData("var key = (new byte[32]);")]
        [InlineData("var key = flag ? data : new byte[32];")]
        [InlineData("var key = data ?? new byte[32];")]
        [InlineData("var key = n switch { 1 => data, _ => new byte[32] };")]
        // the words of a name
        [InlineData("var IKM = new byte[32];")]
        [InlineData("var IKMBytes = new byte[32];")]
        [InlineData("var key2 = new byte[32];")]
        [InlineData("var session_key = new byte[32];")]
        [InlineData("var subkey = new byte[32];")]
        [InlineData("var keyToWrap = span.ToArray();")]
        [InlineData("var privateKeyInfo = span.ToArray();")]
        [InlineData("var keyInfo = span.ToArray();")]
        [InlineData("var privateBytes = new byte[32];")]
        public async Task SecretInOrdinaryArray_Should_Report_WhenASecretByItsNameGetsANewOrdinaryArray(string statement)
        {
            // Act
            var ids = await RunAsync(new SecretInOrdinaryArrayAnalyzer(), Secrets(statement));

            // Assert
            Assert.Equal(["HMD006"], ids);
        }

        [Theory]
        [InlineData("private readonly byte[] _masterKey = new byte[32];")]
        [InlineData("public byte[] PrivateKey { get; } = new byte[32];")]
        [InlineData("public byte[] CreateKeyBuffer() { return new byte[32]; }")]
        [InlineData("public byte[] DeriveSecret(ReadOnlySpan<byte> span) => span.ToArray();")]
        [InlineData("public byte[] Key { get { return new byte[32]; } }")]
        [InlineData("public byte[] Key => new byte[32];")]
        [InlineData("public void Run() { byte[] NewKey() { return new byte[32]; } NewKey(); }")]
        [InlineData("public (byte[] EncapsulationKey, byte[] DecapsulationKey) Pair(byte[] data) { return (data, (byte[])data.Clone()); }")]
        [InlineData("public async Task<byte[]> ReadKeyAsync() { var key = await File.ReadAllBytesAsync(\"k\"); return key; }")]
        [InlineData("public async Task<byte[]> ReadKeyAsync() { var key = await File.ReadAllBytesAsync(\"k\").ConfigureAwait(false); return key; }")]
        public async Task SecretInOrdinaryArray_Should_Report_WhenAMemberThatIsASecretByItsNameMakesTheArray(string member)
        {
            // Act
            var ids = await RunAsync(new SecretInOrdinaryArrayAnalyzer(), SecretMembers(member));

            // Assert
            Assert.Equal(["HMD006"], ids);
        }

        [Theory]
        // the array never moves
        [InlineData("var key = SecretBytes.Allocate(32);")]
        [InlineData("var key = GC.AllocateArray<byte>(32, pinned: true);")]
        [InlineData("var key = GC.AllocateUninitializedArray<byte>(32, true);")]
        // a method of this compilation: the rule reads its body, where it makes its array
        [InlineData("var key = SecretBytes.Own(RandomNumberGenerator.GetBytes(32));")]
        // the name says that the value is public, protected already, or about the secret
        [InlineData("var publicKey = new byte[32];")]
        [InlineData("var publicKeyOfThePrivateKey = new byte[32];")]
        [InlineData("var wrappedKey = span.ToArray();")]
        [InlineData("var encryptedDek = new byte[n];")]
        [InlineData("var keyId = span.ToArray();")]
        [InlineData("var keyLabel = Encoding.UTF8.GetBytes(text);")]
        [InlineData("var passwordSalt = new byte[16];")]
        [InlineData("var passwordHash = new byte[32];")]
        [InlineData("var privateKeyHash = new byte[32];")]
        [InlineData("var encryptedPrivateKey = span.ToArray();")]
        [InlineData("var pubKey = span.ToArray();")]
        // not on the heap, or the name of the element is not a secret
        [InlineData("Span<byte> key = [1, 2, 3];")]
        [InlineData("(byte[] PublicKey, byte[] Label) pair = (span.ToArray(), span.ToArray());")]
        [InlineData("var keys = new byte[3][]; var key = keys[0];")]
        // no word of the name is a secret: a word is not a part of a word
        [InlineData("var buffer = new byte[32];")]
        [InlineData("var output = span.ToArray();")]
        [InlineData("var monkey = new byte[4];")]
        [InlineData("var keyboard = new byte[4];")]
        [InlineData("var turnkeys = new byte[4];")]
        // not a new array of bytes
        [InlineData("var keySizes = new int[3];")]
        [InlineData("var keys = new byte[3][];")]
        [InlineData("var key = data;")]
        [InlineData("var key = Other();")]
        [InlineData("var keyBits = span.ToArray().Length * 8;")]
        [InlineData("var keyText = text.ToCharArray();")]
        // the place that receives the array is not a secret by its name
        [InlineData("var holder = new Holder { Label = new byte[32] };")]
        [InlineData("var engine = new Engine(data); engine.Use(span.ToArray());")]
        [InlineData("Func<byte[]> make = () => new byte[32]; var key = make();")]
        public async Task SecretInOrdinaryArray_Should_ReportNothing_WhenTheArrayNeverMovesOrTheNameIsNotASecret(string statement)
        {
            // Act
            var ids = await RunAsync(new SecretInOrdinaryArrayAnalyzer(), Secrets(statement));

            // Assert
            Assert.Empty(ids);
        }

        [Theory]
        [InlineData("public byte[] CreateBuffer() { return new byte[32]; }")]
        [InlineData("private readonly byte[] _label = new byte[32];")]
        [InlineData("public byte[] GetPublicKey() { return new byte[32]; }")]
        // the verb of a member says that the result is the protected form
        [InlineData("public byte[] WrapKey(ReadOnlySpan<byte> span) => span.ToArray();")]
        [InlineData("public byte[] HashPassword(string text) { return Encoding.UTF8.GetBytes(text); }")]
        // a lambda has no name, and the name of the method around it is not the name of its result
        [InlineData("public byte[] DeriveKey(byte[] data) { Func<byte[]> label = () => new byte[4]; label(); return data; }")]
        [InlineData("public (byte[] EncapsulationKey, byte[] Ciphertext) Pair(byte[] data) { return ((byte[])data.Clone(), (byte[])data.Clone()); }")]
        [InlineData("private Task<byte[]> OwnAsync() { return Task.FromResult(new byte[0]); } public async Task RunAsync() { var key = await OwnAsync().ConfigureAwait(false); }")]
        // a limit of the rule, stated in its summary: it does not follow a local with a neutral name
        [InlineData("public byte[] DeriveKey() { var output = new byte[32]; return output; }")]
        public async Task SecretInOrdinaryArray_Should_ReportNothing_ForAMemberThatIsNotASecretByItsName(string member)
        {
            // Act
            var ids = await RunAsync(new SecretInOrdinaryArrayAnalyzer(), SecretMembers(member));

            // Assert
            Assert.Empty(ids);
        }

        [Fact]
        public async Task SecretInOrdinaryArray_Should_NameThePlaceAndTheSourceOfTheArray()
        {
            // Act
            var messages = await AnalyzerHarness.RunMessagesAsync(
                new SecretInOrdinaryArrayAnalyzer(),
                Secrets("var passwordBytes = Encoding.UTF8.GetBytes(text); var kek = GC.AllocateArray<byte>(n); _key = (byte[])data.Clone();"));

            // Assert
            Assert.Equal(3, messages.Count);
            Assert.StartsWith("'passwordBytes' is a secret by its name, and 'Encoding.GetBytes()' puts it", messages[0]);
            Assert.StartsWith("'kek' is a secret by its name, and 'GC.AllocateArray() without pinned: true' puts it", messages[1]);
            Assert.StartsWith("'_key' is a secret by its name, and 'Array.Clone()' puts it", messages[2]);
        }

        [Fact]
        public void EveryRule_Should_HaveItsOwnId_AndBeAnErrorInTheLibrary()
        {
            // Arrange
            DiagnosticAnalyzer[] analyzers =
            [
                new AsyncVoidAnalyzer(),
                new SyncOverAsyncAnalyzer(),
                new CultureSensitiveInterpolationAnalyzer(),
                new LostCauseAnalyzer(),
                new NullableDefaultAnalyzer(),
                new SecretInOrdinaryArrayAnalyzer(),
                new SecretBufferWithoutUsingAnalyzer(),
                new SecretBufferInMemberAnalyzer(),
                new SecretDestinationAnalyzer(),
                new WipedBufferLeavesMethodAnalyzer(),
                new SecretCopyInReaderAnalyzer(),
                new OutParameterAnalyzer(),
                new TryWithoutBoolAnalyzer(),
                new NullWithoutNullableReturnAnalyzer(),
                new DebuggerDisplayAnalyzer(),
                new PlatformExceptionAnalyzer(),
                new ExceptionTextAnalyzer(),
                new OneTypePerFileAnalyzer(),
                new DisposableWithoutOwnerAnalyzer(),
                new DisposedValueLeavesMethodAnalyzer(),
                new OwnedMemberAnalyzer(),
                new ForeignDisposableAnalyzer()
            ];

            // Act
            var ids = analyzers.SelectMany(x => x.SupportedDiagnostics).Select(x => x.Id).ToArray();
            var exported = typeof(AsyncVoidAnalyzer).Assembly.GetTypes()
                .Count(x => !x.IsAbstract && typeof(DiagnosticAnalyzer).IsAssignableFrom(x));

            // Assert: no rule of the assembly is missing here, and no id is used twice
            Assert.Equal(exported, analyzers.Length);
            Assert.Equal(ids.Length, ids.Distinct().Count());

            // Assert: the project file of the library turns each of them into an error
            var project = File.ReadAllText(LibraryProjectPath());

            Assert.All(ids, id => Assert.Contains(id + ";", WarningsAsErrors(project) + ";"));
        }

        // The owner's order of 2027-01-02: the compiler runs the rules over the code that matters, and not over the tests.
        // The test project references the rules as an ordinary assembly.
        [Fact]
        public void TheRules_Should_RunForTheLibraryAndTheBenchmarkOnly()
        {
            var root = Path.GetFullPath(Path.Combine(InteropBoundaryTests.LibraryDirectory(), "..", ".."));
            var projects = new[] { "Sources", "Tests" }
                .SelectMany(x => Directory.EnumerateFiles(Path.Combine(root, x), "*.csproj", SearchOption.AllDirectories))
                .ToList();

            var withRules = projects
                .Where(x => XDocument.Load(x).Descendants("ProjectReference").Any(reference =>
                    ((string)reference.Attribute("Include")).EndsWith("Analyzers.csproj", StringComparison.Ordinal)
                    && (string)reference.Attribute("OutputItemType") == "Analyzer"))
                .Select(Path.GetFileName)
                .Order(StringComparer.Ordinal);

            Assert.Contains(projects, x => Path.GetFileName(x) == "Tests.csproj");
            Assert.Equal(["Benchmarks.csproj", "Main.csproj"], withRules);
        }

        private static string WarningsAsErrors(string project)
        {
            const string open = "<WarningsAsErrors>";
            var start = project.IndexOf(open, StringComparison.Ordinal);

            Assert.True(start >= 0, "Main.csproj has no WarningsAsErrors element");

            var end = project.IndexOf("</WarningsAsErrors>", start, StringComparison.Ordinal);

            return project.Substring(start + open.Length, end - start - open.Length);
        }

        private static string LibraryProjectPath()
        {
            for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory != null; directory = directory.Parent)
            {
                var candidate = Path.Combine(directory.FullName, "Sources", "Main", "Main.csproj");

                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }

            throw new FileNotFoundException("Sources/Main/Main.csproj was not found above " + AppContext.BaseDirectory);
        }

        private static string Blocking(string statement)
        {
            return Prelude + @"
public class Other { public int GetResult() { return 1; } }
public class DerivedTask : Task { public DerivedTask() : base(() => { }) { } }

public class C
{
    private readonly SemaphoreSlim gate = new SemaphoreSlim(1);
    private readonly Outcome outcome = new Outcome();
    private readonly Other other = new Other();
    private Task Work() { return Task.CompletedTask; }
    private Task<int> Number() { return Task.FromResult(1); }
    private ValueTask Valued() { return default; }
    private ValueTask<int> ValuedNumber() { return default; }
    private DerivedTask Derived() { return new DerivedTask(); }
    public void Run()
    {
        " + statement + @"
    }
}";
        }

        private static string Interpolation(string statement)
        {
            return @"
using System;
using System.Globalization;
using System.Text;

public enum Kind { One, Two }

public class C
{
    public void Run(
        string name, int count, bool flag, Guid id, Kind kind, decimal amount, double ratio, float single, decimal? maybe,
        DateTime when, DateTimeOffset offset, DateOnly day, TimeOnly hour, TimeSpan span, StringBuilder builder)
    {
        " + statement + @"
    }
}";
        }

        private const string SecretsPrelude = @"
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

public static class SecretBytes
{
    public static byte[] Allocate(int length) { return GC.AllocateArray<byte>(length, pinned: true); }
    public static byte[] Own(byte[] fresh) { return fresh; }
}
public class Holder { public byte[] Key { get; set; } public byte[] Label { get; set; } }
public class Engine { public Engine(byte[] key) { } public void Use(byte[] label) { } }
";

        private static string Secrets(string statement)
        {
            return SecretsPrelude + @"
public class C
{
    private byte[] _key;
    public byte[] Secret { get; set; }
    private byte[] Other() { return _key; }
    public void Run(byte[] data, ReadOnlySpan<byte> span, string text, int n, bool flag, List<byte> list)
    {
        " + statement + @"
    }
}";
        }

        private static string SecretMembers(string member)
        {
            return SecretsPrelude + "public class C { " + member + " }";
        }

        private static string Handling(string handler)
        {
            return Prelude + "public class NoCauseException : Exception { } "
                + "public class C { public void Run() { try { Console.WriteLine(); } " + handler + " } }";
        }

        private static Task<IReadOnlyList<string>> RunAsync(DiagnosticAnalyzer analyzer, string source)
        {
            return AnalyzerHarness.RunAsync(analyzer, source);
        }
    }
}
