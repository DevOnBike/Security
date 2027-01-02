using DevOnBike.Heimdall.Analyzers;

namespace DevOnBike.Security.Tests.Analyzers
{
    /// <summary>
    /// HMD018: one file holds one type and has its name. The rule is an error in the library only (owner's order of
    /// 2027-01-02); this project and the benchmark switch it off.
    /// </summary>
    public sealed class OneTypePerFileAnalyzerTests
    {
        private const string Move = "; one file holds one type, and has its name: move it to ";

        [Theory]
        [InlineData("public class A { } public class B { }", "'B' is in the file of 'A'", "B")]
        [InlineData("public class A { } public enum B { One }", "'B' is in the file of 'A'", "B")]
        [InlineData("public class A { } public struct B { }", "'B' is in the file of 'A'", "B")]
        [InlineData("public class A { } public record B(int Value);", "'B' is in the file of 'A'", "B")]
        [InlineData("public class A { } public readonly record struct B(int Value);", "'B' is in the file of 'A'", "B")]
        [InlineData("public class A { } public interface B { }", "'B' is in the file of 'A'", "B")]
        [InlineData("public class A { } public delegate void B();", "'B' is in the file of 'A'", "B")]
        [InlineData("namespace N { public class A { } } namespace M { public class B { } }", "'B' is in the file of 'A'", "B")]
        // the type with the name of the file owns it, also when it is the second one
        [InlineData("public enum B { One } public class A { }", "'B' is in the file of 'A'", "B")]
        // two types with one name: the number of type parameters is another one
        [InlineData("public class A { } public class A<T> { }", "'A' is in the file of 'A'", "A")]
        [InlineData("public partial class A { } public partial class A<T> { }", "'A' is in the file of 'A'", "A")]
        // a type inside a type, also a private one
        [InlineData("public class A { private sealed class B { } }", "'B' is declared inside 'A'", "B")]
        [InlineData("public class A { public enum B { One } }", "'B' is declared inside 'A'", "B")]
        [InlineData("public class A { private delegate void B(); }", "'B' is declared inside 'A'", "B")]
        [InlineData("public interface A { public sealed record B(int Value); }", "'B' is declared inside 'A'", "B")]
        // the name of the file
        [InlineData("public class B { }", "'B' is in a file with the name 'A'", "B")]
        [InlineData("public class a { }", "'a' is in a file with the name 'A'", "a")]
        public async Task TheRule_Should_ReportASecondType_AndAnotherName(string source, string what, string file)
        {
            // Act
            var messages = await AnalyzerHarness.RunMessagesAsync(new OneTypePerFileAnalyzer(), source, path: "C:/code/A.cs");

            // Assert
            Assert.Equal([what + Move + "'" + file + ".cs'"], messages);
        }

        [Fact]
        public async Task TheRule_Should_ReportEachExtraType()
        {
            // Act
            var messages = await AnalyzerHarness.RunMessagesAsync(
                new OneTypePerFileAnalyzer(), "public class A { class B { class C { } } } enum D { One } delegate void E();", path: "A.cs");

            // Assert
            Assert.Equal(4, messages.Count);
        }

        [Theory]
        [InlineData("public class A { public int Value { get; } }", "A.cs")]
        [InlineData("namespace N; public sealed record A(int Value);", "/code/A.cs")]
        [InlineData("public class A<T> { }", "A.cs")]
        // two parts of one type
        [InlineData("public partial class A { } public partial class A { }", "A.cs")]
        // a block of extension members has no name
        [InlineData("public static class A { extension(string text) { public int Twice => text.Length * 2; } }", "A.cs")]
        // no type, and a source that has no file
        [InlineData("global using System;", "Usings.cs")]
        [InlineData("public class A { }", "")]
        public async Task TheRule_Should_ReportNothing_ForOneType(string source, string path)
        {
            // Act
            var messages = await AnalyzerHarness.RunMessagesAsync(new OneTypePerFileAnalyzer(), source, path: path);

            // Assert
            Assert.Empty(messages);
        }
    }
}
