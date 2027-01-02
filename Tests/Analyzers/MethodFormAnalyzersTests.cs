using DevOnBike.Heimdall.Analyzers;

namespace DevOnBike.Security.Tests.Analyzers
{
    /// <summary>
    /// The three rules about the form of a method: HMD012 (no <c>out</c> parameter in a declaration of this
    /// repository), HMD013 (a <c>Try</c> method returns <c>bool</c>) and HMD014 (a method that returns
    /// <c>null</c> has a nullable return type). The first two are errors in the library, in the tests and in the
    /// benchmark, so the build of this project is a test of them too; the third is an error in the library.
    /// </summary>
    public sealed class MethodFormAnalyzersTests
    {
        private const string Prelude = @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
";

        // one out parameter each, reported at the base type
        private const string OwnInterface = "public interface IParser { bool Parse(string text, out int value); } ";
        private const string OwnBaseClass = "public abstract class Reader { public abstract bool Read(out int value); } ";

        [Theory]
        [InlineData("public class C { public bool TryRead(out int value) { value = 1; return true; } }", 1)]
        [InlineData("public class C { private static string Name(byte[] data, out bool more) { more = false; return null; } }", 1)]
        [InlineData("public class C { internal void Split(string text, out string left, out string right) { left = right = text; } }", 2)]
        [InlineData("public class C { public C(out int made) { made = 1; } }", 1)]
        [InlineData("public class C { public void M() { bool Local(out int value) { value = 1; return true; } Local(out _); } }", 1)]
        [InlineData("public class C { public void M() { static void Local(out int value) { value = 1; } Local(out _); } }", 1)]
        [InlineData("public delegate bool Export(Span<byte> destination, out int written);", 1)]
        [InlineData("public class C { private delegate void Two(out int a, out int b); }", 2)]
        [InlineData("public interface IOwn { bool Get(string key, out int value); }", 1)]
        [InlineData("public abstract class Own { public abstract bool Get(out int value); }", 1)]
        [InlineData("public static class E { public static bool Get(this string text, out int value) { value = 0; return false; } }", 1)]
        [InlineData("public class C { public static bool operator +(C left, C right) => true; public void Read<T>(out T value) { value = default; } }", 1)]
        [InlineData("public partial class C { private partial void Fill(out int value); } public partial class C { private partial void Fill(out int value) { value = 1; } }", 1)]
        [InlineData("public struct S { public void Deconstruct(out int a, int b) { a = b; } }", 1)]
        public async Task OutParameter_Should_Report_EachOutParameterOfADeclarationOfOurOwn(string type, int expected)
        {
            // Act
            var ids = await AnalyzerHarness.RunAsync(new OutParameterAnalyzer(), Prelude + type);

            // Assert
            Assert.Equal(Enumerable.Repeat(OutParameterAnalyzer.DiagnosticId, expected), ids);
        }

        [Theory]
        // a value that can be absent, in place of the flag
        [InlineData("public class C { public int? Read(string text) => int.TryParse(text, out var value) ? value : null; }")]
        [InlineData("public class C { public (string Type, bool More) Name(byte[] data) => (null, false); }")]
        // a call of a method of the platform is not a declaration
        [InlineData("public class C { public int M(Dictionary<string, int> map) { return map.TryGetValue(\"a\", out var value) ? value : 0; } }")]
        [InlineData("public class C { public bool M(string text) { return int.TryParse(text, out _); } }")]
        // ref and in are other contracts
        [InlineData("public class C { public void M(ref int value, in int other) { value = other; } }")]
        // the signature is given: the system, an interface of the platform, the language
        [InlineData("public class C : IReadOnlyDictionary<string, int> { public bool TryGetValue(string key, out int value) { value = 0; return false; } public bool ContainsKey(string key) => false; public int this[string key] => 0; public IEnumerable<string> Keys => null; public IEnumerable<int> Values => null; public int Count => 0; public IEnumerator<KeyValuePair<string, int>> GetEnumerator() => null; System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => null; }")]
        [InlineData("public static class N { [DllImport(\"kernel32\")] public static extern bool VirtualProtect(IntPtr a, UIntPtr b, uint c, out uint old); }")]
        [InlineData("public class C : IEqualityComparer<int> { public bool Equals(int a, int b) => a == b; public int GetHashCode(int a) => a; }")]
        [InlineData("public struct S { public void Deconstruct(out int a, out int b) { a = b = 1; } }")]
        [InlineData("public static class E { public static void Deconstruct(this string text, out int a, out int b) { a = b = 1; } }")]
        // a record writes its own Deconstruct
        [InlineData("public record R(int A, int B);")]
        // a lambda takes its parameters from its delegate type
        [InlineData("public class C { public Func<int> M() { return () => 1; } }")]
        public async Task OutParameter_Should_ReportNothing_WhenNoDeclarationOfOurOwnHasOne(string type)
        {
            // Act
            var ids = await AnalyzerHarness.RunAsync(new OutParameterAnalyzer(), Prelude + type);

            // Assert
            Assert.Empty(ids);
        }

        [Theory]
        [InlineData(OwnBaseClass + "public class C : Reader { public override bool Read(out int value) { value = 1; return true; } }")]
        [InlineData(OwnInterface + "public class C : IParser { public bool Parse(string text, out int value) { value = 1; return true; } }")]
        [InlineData(OwnInterface + "public class C : IParser { bool IParser.Parse(string text, out int value) { value = 1; return true; } }")]
        [InlineData(OwnInterface + "public struct S : IParser { public bool Parse(string text, out int value) { value = 1; return true; } }")]
        public async Task OutParameter_Should_ReportAtTheBaseTypeOnly_WhenABaseTypeOfOurOwnGivesTheSignature(string types)
        {
            // Act
            var diagnostics = await AnalyzerHarness.RunMessagesAsync(new OutParameterAnalyzer(), Prelude + types);

            // Assert: one report, for the one declaration that can change the signature
            Assert.Single(diagnostics);
        }

        [Fact]
        public async Task OutParameter_Should_NameTheMethodAndTheParameter()
        {
            // Arrange
            const string type = "public class C { public bool TryRead(string text, out int value) { value = 1; return true; } }";

            // Act
            var messages = await AnalyzerHarness.RunMessagesAsync(new OutParameterAnalyzer(), Prelude + type);

            // Assert
            var message = Assert.Single(messages);

            Assert.Contains("'TryRead'", message, StringComparison.Ordinal);
            Assert.Contains("'value'", message, StringComparison.Ordinal);
            Assert.Contains("return the value", message, StringComparison.Ordinal);
        }

        [Theory]
        [InlineData("public class C { public object TryAllocate(int length) => null; }", "a return type that can be null")]
        [InlineData("public class C { public int? TryRead() => null; }", "a return type that can be null")]
        [InlineData("public class C { private static void TryDelete(string path) { } }", "a name that says what it does")]
        [InlineData("public class C { public Task<int> TryReadAsync() => Task.FromResult(1); }", "a return type that can be null")]
        [InlineData("public class C { public Task TryRunAsync() => Task.CompletedTask; }", "a name without the prefix")]
        [InlineData("public partial class C { private partial string TryName(); } public partial class C { private partial string TryName() => null; }", "a name without the prefix")]
        [InlineData("public class C { public string Try() => null; }", "a return type that can be null")]
        [InlineData("public class C { public void M() { int? TryLocal() => null; TryLocal(); } }", "a return type that can be null")]
        [InlineData("public interface IOwn { string TryGet(string key); }", "a return type that can be null")]
        [InlineData("public static class E { public static string Try2(this string text) => text; }", "a return type that can be null")]
        public async Task ATryMethod_Should_Report_WhenATryMethodReturnsAnotherType(string type, string advice)
        {
            // Act
            var messages = await AnalyzerHarness.RunMessagesAsync(new TryWithoutBoolAnalyzer(), Prelude + type);

            // Assert
            Assert.Contains(advice, Assert.Single(messages), StringComparison.Ordinal);
        }

        [Theory]
        [InlineData("public class C { public bool TryEnter() => true; }")]
        [InlineData("public class C { public async Task<bool> TryEnterAsync() { await Task.Yield(); return true; } }")]
        [InlineData("public class C { public ValueTask<bool> TryEnterAsync() => new ValueTask<bool>(true); }")]
        [InlineData("public class C { public void M() { bool TryLocal() => true; TryLocal(); } }")]
        // the name is read by its letters: these are no Try methods
        [InlineData("public class C { public string Trygve() => null; public int Tryout() => 1; public int Retry() => 1; }")]
        // a property and a field are not methods
        [InlineData("public class C { public int TryCount { get; set; } public string TryName; }")]
        // another type gives the signature
        [InlineData("public interface ILegacy { string TryGet(string key); } public class C : ILegacy { public string TryGet(string key) => key; }")]
        [InlineData("public abstract class Legacy { public abstract string TryGet(); } public class C : Legacy { public override string TryGet() => null; }")]
        public async Task ATryMethod_Should_ReportNothing_WhenTheMethodReturnsBool_OrIsNoTryMethod(string type)
        {
            // Act
            var ids = await AnalyzerHarness.RunAsync(new TryWithoutBoolAnalyzer(), Prelude + type);

            // Assert: the two rows with a base type report at the base type only
            Assert.Equal(type.Contains("Legacy", StringComparison.Ordinal) ? 1 : 0, ids.Count);
        }

        [Theory]
        [InlineData("public class C { public string Name(bool ok) { if (ok) { return \"a\"; } return null; } }", "'string?'")]
        [InlineData("public class C { public string Name() => null; }", "'string?'")]
        [InlineData("public class C { public string Name(bool ok) => ok ? \"a\" : null; }", "'string?'")]
        [InlineData("public class C { public string Name(int n) => n switch { 1 => \"a\", _ => null }; }", "'string?'")]
        [InlineData("public class C { public string Name(string text) => text ?? null; }", "'string?'")]
        [InlineData("public class C { public string Name() { return default; } }", "'string?'")]
        [InlineData("public class C { public string Name() { return default(string); } }", "'string?'")]
        [InlineData("public class C { public byte[] Data() { return null; } }", "'byte[]?'")]
        [InlineData("public class C { public string Name { get { return null; } } }", "'string?'")]
        [InlineData("public class C { public string Name => null; }", "'string?'")]
        [InlineData("public class C { public string this[int index] => null; }", "'string?'")]
        [InlineData("public class C { public async Task<string> NameAsync() { await Task.Yield(); return null; } }", "'Task<string?>'")]
        [InlineData("public class C { public void M() { string Local() => null; Local(); } }", "'string?'")]
        [InlineData("public class C<T> where T : class { public T Get() => null; }", "'T?'")]
        [InlineData("public abstract class B { public abstract string Name(); } public class C : B { public override string Name() => null; }", "'string?'")]
        [InlineData("public interface IOwn { string Name(); } public class C : IOwn { public string Name() => null; }", "'string?'")]
        public async Task ReturnedNull_Should_Report_WhenTheReturnTypeIsNotNullable(string type, string corrected)
        {
            // Act
            var messages = await AnalyzerHarness.RunMessagesAsync(new NullWithoutNullableReturnAnalyzer(), Prelude + type);

            // Assert: once for the method, with the type to write and the line for a file without nullable types
            var message = Assert.Single(messages);

            Assert.Contains(corrected, message, StringComparison.Ordinal);
            Assert.Contains("#nullable enable", message, StringComparison.Ordinal);
        }

        [Fact]
        public async Task ReturnedNull_Should_ReportOnce_ForAMethodWithSeveralNullReturns_AndNotAskForTheDirectiveWhereItIsOn()
        {
            // Arrange
            const string type = "#nullable enable\npublic class C { public string Name(int n) { if (n == 1) { return null; } if (n == 2) { return null; } return \"a\"; } }";

            // Act
            var messages = await AnalyzerHarness.RunMessagesAsync(new NullWithoutNullableReturnAnalyzer(), type);

            // Assert
            var message = Assert.Single(messages);

            Assert.Contains("'Name'", message, StringComparison.Ordinal);
            Assert.DoesNotContain("#nullable enable", message, StringComparison.Ordinal);
        }

        [Theory]
        // the type says it
        [InlineData("#nullable enable\npublic class C { public string? Name() => null; }")]
        [InlineData("#nullable enable\npublic class C { public string? Name { get { return null; } } }")]
        [InlineData("#nullable enable\nusing System.Threading.Tasks;\npublic class C { public async Task<string?> NameAsync() { await Task.Yield(); return null; } }")]
        [InlineData("#nullable enable\npublic class C<T> where T : class { public T? Get() => null; }")]
        [InlineData("#nullable enable\npublic class C { public byte[]? Data(bool ok) => ok ? new byte[1] : null; }")]
        // a value type has its own nullable form, and the compiler requires it
        [InlineData("public class C { public int? Count() => null; public int Zero() { return default; } }")]
        // no null is returned
        [InlineData("public class C { public string Name() => \"a\"; public void M() { return; } }")]
        // a lambda takes its return type from its delegate
        [InlineData("public class C { public Func<string> M() { return () => null; } }")]
        // another assembly gives the signature
        [InlineData("public class C { public override string ToString() => null; }")]
        [InlineData("public class C : IFormattable { public string ToString(string format, IFormatProvider provider) => null; }")]
        // the rule does not follow a variable: that is the work of the compiler in a nullable context
        [InlineData("public class C { public string Name() { string text = null; return text; } }")]
        public async Task ReturnedNull_Should_ReportNothing_WhenTheTypeSaysIt_OrNoNullIsReturned(string type)
        {
            // Act
            var ids = await AnalyzerHarness.RunAsync(new NullWithoutNullableReturnAnalyzer(), type.StartsWith("#nullable", StringComparison.Ordinal) ? type : Prelude + type);

            // Assert
            Assert.Empty(ids);
        }
    }
}
