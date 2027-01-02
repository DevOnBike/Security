using System.Collections.Immutable;
using System.Globalization;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Diagnostics;

namespace DevOnBike.Security.Tests.Analyzers
{
    /// <summary>
    /// Compiles a snippet in memory and runs one rule of <c>Sources/Analyzers</c> over it.
    ///
    /// <para>A rule that never reports looks the same as a rule that is correct. A build of the library
    /// proves only that a rule is silent on clean code; these tests prove that it fires on wrong code.</para>
    /// </summary>
    internal static class AnalyzerHarness
    {
        private static readonly HashSet<string> Referenced = new(StringComparer.OrdinalIgnoreCase)
        {
            "System.Runtime.dll",
            "System.Threading.dll",
            "System.Console.dll",
            "System.Security.Cryptography.dll",
            "System.Collections.dll",
            "System.Memory.dll",
            "System.Linq.dll",
            "System.Formats.Asn1.dll",
        };

        /// <summary>The ids of the diagnostics that the analyzer reports for <paramref name="source"/>, in source order.</summary>
        /// <param name="withLibrary">
        /// <c>true</c>: the snippet is compiled against the built library and against ASP.NET Core Data Protection,
        /// so a rule about the types of <c>Sources/Main/Primitives</c> is tested with those types themselves. Such a
        /// rule finds them by name; after a change of a name its tests here fail, and the rule is not silent unseen.
        /// </param>
        public static async Task<IReadOnlyList<string>> RunAsync(DiagnosticAnalyzer analyzer, string source, bool withLibrary = false)
        {
            var results = await RunDiagnosticsAsync(analyzer, source, withLibrary);

            return results.Select(x => x.Id).ToArray();
        }

        /// <summary>The messages of the diagnostics that the analyzer reports for <paramref name="source"/>, in source order.</summary>
        /// <param name="path">The path that the snippet has for the rule; empty for a source without a file.</param>
        public static async Task<IReadOnlyList<string>> RunMessagesAsync(DiagnosticAnalyzer analyzer, string source, bool withLibrary = false, string path = "")
        {
            var results = await RunDiagnosticsAsync(analyzer, source, withLibrary, path);

            return results.Select(x => x.GetMessage(CultureInfo.InvariantCulture)).ToArray();
        }

        private static async Task<IReadOnlyList<Diagnostic>> RunDiagnosticsAsync(DiagnosticAnalyzer analyzer, string source, bool withLibrary, string path = "")
        {
            ArgumentNullException.ThrowIfNull(analyzer);
            ArgumentNullException.ThrowIfNull(source);

            var tree = CSharpSyntaxTree.ParseText(source, path: path);

            var references = new List<MetadataReference>
            {
                MetadataReference.CreateFromFile(typeof(object).Assembly.Location),
            };

            var runtime = AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES") as string ?? string.Empty;

            foreach (var assembly in runtime.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
            {
                if (Referenced.Contains(Path.GetFileName(assembly)))
                {
                    references.Add(MetadataReference.CreateFromFile(assembly));
                }
            }

            if (withLibrary)
            {
                references.Add(MetadataReference.CreateFromFile(typeof(DevOnBike.Heimdall.Primitives.SafeByteArray).Assembly.Location));
                references.Add(MetadataReference.CreateFromFile(typeof(Microsoft.AspNetCore.DataProtection.ISecret).Assembly.Location));
            }

            // The rules read internal types of the library too (ProtectedSecret), as in the library itself. A snippet
            // can name them because the library shows its internals to an assembly with the name of the tests.
            var compilation = CSharpCompilation.Create(
                withLibrary ? typeof(AnalyzerHarness).Assembly.GetName().Name : "AnalyzerHarness",
                [tree],
                references,
                new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));

            // A snippet that does not compile makes every list of diagnostics meaningless, so it fails here.
            var compileErrors = compilation.GetDiagnostics()
                .Where(x => x.Severity == DiagnosticSeverity.Error)
                .Select(x => x.ToString())
                .ToArray();

            Assert.True(
                compileErrors.Length == 0,
                "the test snippet does not compile: " + string.Join("; ", compileErrors));

            var withAnalyzer = compilation.WithAnalyzers(ImmutableArray.Create(analyzer));
            var results = await withAnalyzer.GetAnalyzerDiagnosticsAsync();

            return results
                .OrderBy(x => x.Location.SourceSpan.Start)
                .ToArray();
        }
    }
}
