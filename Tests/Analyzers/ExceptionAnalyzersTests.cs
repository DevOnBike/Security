using DevOnBike.Heimdall.Analyzers;

namespace DevOnBike.Security.Tests.Analyzers
{
    /// <summary>
    /// The rules for the exceptions of the library: HMD016 (the library makes its own exception types and not those of the
    /// platform) and HMD017 (the texts of an exception are in its type), and HMD004 where a static method makes the
    /// exception. All are errors in the library only, so a wrong place in <c>Sources/Main</c> stops the build.
    /// </summary>
    public sealed class ExceptionAnalyzersTests
    {
        private const string Prelude = @"
using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading.Tasks;

public sealed class OwnException : FormatException
{
    private OwnException(string message, Exception cause = null) : base(message, cause) { }
    internal static void ThrowIfShort(bool isShort) { if (isShort) { throw new OwnException(""too short""); } }
    internal static OwnException NotReadable(Exception cause) { return new(""not readable"", cause); }
    internal static OwnException NoHeader(int offset) => new(""no header at "" + offset);
}

public sealed class NoCauseException : FormatException
{
    private NoCauseException(string message) : base(message) { }
    internal static NoCauseException Missing() => new(""missing"");
}
";

        [Theory]
        [InlineData("public class C { public void M() { throw new FormatException(\"text\"); } }")]
        [InlineData("public class C { public void M() { throw new CryptographicException(\"text\"); } }")]
        [InlineData("public class C { public object M(object x) => x ?? throw new InvalidOperationException(\"text\"); }")]
        [InlineData("public class C { public int M(int x) => x switch { 1 => 2, _ => throw new NotSupportedException() }; }")]
        // also outside a throw: a helper that returns the exception
        [InlineData("public class C { private static Exception Make() { return new PlatformNotSupportedException(\"text\"); } }")]
        [InlineData("public class C { private static FormatException Make() => new(\"text\"); }")]
        [InlineData("public class C { public Task M() => Task.FromException(new IOException(\"text\")); }")]
        // without the name of a type, this is a System.Exception
        [InlineData("public class C { public void M() { throw new(\"text\"); } }")]
        [InlineData("public sealed class Other : FormatException { private Other(string message) : base(message) { } internal static void ThrowIfShort(bool isShort) { if (isShort) { throw new(\"text\"); } } }")]
        // an exception type that raises or returns a type of the platform
        [InlineData("public sealed class Other : FormatException { private Other(string message) : base(message) { } internal static void ThrowIfShort() { throw new FormatException(\"text\"); } }")]
        [InlineData("public sealed class Other : FormatException { private Other(string message) : base(message) { } internal static FormatException Short() => new(\"text\"); }")]
        public async Task PlatformException_Should_Report_WhenTheLibraryMakesAnExceptionOfThePlatform(string type)
        {
            // Act
            var ids = await AnalyzerHarness.RunAsync(new PlatformExceptionAnalyzer(), Prelude + type);

            // Assert
            Assert.Equal([PlatformExceptionAnalyzer.DiagnosticId], ids);
        }

        [Theory]
        [InlineData("public class C { public void M(bool x) { OwnException.ThrowIfShort(x); } }")]
        [InlineData("public class C { public void M(int x) { throw OwnException.NoHeader(x); } }")]
        [InlineData("public class C { public void M() { try { } catch (Exception e) { throw OwnException.NotReadable(e); } } }")]
        // an error of the caller: the platform has the one right type
        [InlineData("public class C { public void M(string x) { throw new ArgumentException(\"text\", nameof(x)); } }")]
        [InlineData("public class C { public void M(string x) { throw new ArgumentNullException(nameof(x)); } }")]
        [InlineData("public class C { public void M(int x) { throw new ArgumentOutOfRangeException(nameof(x)); } }")]
        [InlineData("public class C { public void M() { throw new ObjectDisposedException(nameof(C)); } }")]
        // not made here
        [InlineData("public class C { public void M() { try { } catch (FormatException) { throw; } } }")]
        [InlineData("public class C { public void M(Task t) { throw t.Exception; } }")]
        // the cause that an exception type gives to its base type
        [InlineData("public sealed class Late : TaskCanceledException { private Late(string message, Exception cause) : base(message, new TimeoutException(message, cause)) { } }")]
        public async Task PlatformException_Should_ReportNothing_ForOwnTypes_AndForAnErrorOfTheCaller(string type)
        {
            // Act
            var ids = await AnalyzerHarness.RunAsync(new PlatformExceptionAnalyzer(), Prelude + type);

            // Assert
            Assert.Empty(ids);
        }

        [Theory]
        [InlineData("public sealed class Other : FormatException { public Other(string message) : base(message) { } }", 1)]
        [InlineData("public sealed class Other : FormatException { internal Other(string message) : base(message) { } }", 1)]
        [InlineData("public class Other : FormatException { protected Other(string message) : base(message) { } }", 1)]
        [InlineData("public sealed class Other : FormatException { public Other() { } private Other(string message) : base(message) { } }", 1)]
        // the constructor that the compiler adds, and the one in the head of the class
        [InlineData("public sealed class Other : FormatException { }", 1)]
        [InlineData("public sealed class Other(string message) : FormatException(message) { }", 1)]
        // a private constructor does not help when a method takes the text
        [InlineData("public sealed class Other : FormatException { private Other(string m) : base(m) { } internal static void ThrowIf(bool x, string message) { if (x) { throw new Other(message); } } }", 1)]
        [InlineData("public sealed class Other : FormatException { private Other(string m) : base(m) { } public static Other With(string text) => new(text); }", 1)]
        [InlineData("public sealed class Other : FormatException { public Other(string m) : base(m) { } public static Other With(string text) => new(text); }", 2)]
        public async Task ExceptionText_Should_Report_WhenOtherCodeCanGiveTheText(string type, int expected)
        {
            // Act
            var ids = await AnalyzerHarness.RunAsync(new ExceptionTextAnalyzer(), Prelude + type);

            // Assert
            Assert.Equal(Enumerable.Repeat(ExceptionTextAnalyzer.DiagnosticId, expected), ids);
        }

        [Theory]
        // the two types of the prelude: private constructors, and parameters that are facts
        [InlineData("")]
        [InlineData("public sealed class Other : FormatException { private Other(string m) : base(m) { } internal static Other Filter(string name) => new(\"unknown filter \" + name); }")]
        [InlineData("public sealed class Other : FormatException { private Other(string m) : base(m) { } internal static Other A() => Make(\"a\"); private static Other Make(string message) => new(message); }")]
        // not an exception
        [InlineData("public sealed class Log { public Log(string message) { } public static void Write(string text) { } }")]
        public async Task ExceptionText_Should_ReportNothing_WhenTheTypeHoldsItsTexts(string type)
        {
            // Act
            var ids = await AnalyzerHarness.RunAsync(new ExceptionTextAnalyzer(), Prelude + type);

            // Assert
            Assert.Empty(ids);
        }

        [Theory]
        [InlineData("catch (Exception) { throw OwnException.NoHeader(1); }", true)]
        [InlineData("catch (Exception) { throw OwnException.NotReadable(null); }", true)]
        [InlineData("catch (Exception e) when (e is not OutOfMemoryException) { throw OwnException.NoHeader(1); }", true)]
        // the method throws itself
        [InlineData("catch (Exception) { OwnException.ThrowIfShort(true); }", true)]
        [InlineData("catch (Exception e) { OwnException.ThrowIfShort(true); throw OwnException.NotReadable(e); }", false)]
        [InlineData("catch (Exception e) { throw OwnException.NotReadable(e); }", false)]
        // a check of an argument says nothing about the failure
        [InlineData("catch (Exception) { ArgumentNullException.ThrowIfNull(Console.Out); }", false)]
        // the type has no constructor that takes a cause
        [InlineData("catch (Exception) { throw NoCauseException.Missing(); }", false)]
        // a static method of a class that is not an exception can do anything with the failure
        [InlineData("catch (Exception) { throw Helper.Make(); }", false)]
        public async Task LostCause_Should_ReadAStaticMethodOfAnExceptionType_AsItReadsNew(string handler, bool reported)
        {
            // Arrange
            var source = Prelude + "public static class Helper { public static Exception Make() => null; } public class C { public void M() { try { Console.WriteLine(); } " + handler + " } }";

            // Act
            var ids = await AnalyzerHarness.RunAsync(new LostCauseAnalyzer(), source);

            // Assert
            Assert.Equal(reported ? ["HMD004"] : Array.Empty<string>(), ids);
        }
    }
}
