using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// HMD016 - the library makes an exception of the platform or of another library (<c>new FormatException("...")</c>).
    ///
    /// <para>The types of <c>Sources/Main/Exceptions</c> name what went wrong in the words of this library
    /// (<c>MalformedPdfException</c>), and each of them holds its texts itself. The code that finds a failure calls a
    /// static method of the type and writes no text: <c>MalformedPdfException.ThrowIfNoPage(found is null)</c>.</para>
    ///
    /// <para>Not reported, because the platform has the one right type for an error of the caller and every .NET
    /// developer expects it: <c>ArgumentException</c> with the types derived from it, and
    /// <c>ObjectDisposedException</c>. Also not reported: an exception that an exception type gives to another one as its
    /// cause, such as the inner <c>TimeoutException</c> of a passed deadline.</para>
    ///
    /// <para><c>throw new("...")</c> without the name of a type is a plain <c>System.Exception</c> for the compiler, also inside an
    /// exception type, where it looks like an object of that type. The rule reports it there too.</para>
    ///
    /// <para>The rule reads <c>new</c>, also outside a <c>throw</c>, so a helper that returns an exception is found. It does not
    /// report <c>throw;</c>, or an exception that the platform or Bouncy Castle raises and this code lets through.</para>
    /// </summary>
    [DiagnosticAnalyzer(LanguageNames.CSharp)]
    public sealed class PlatformExceptionAnalyzer : DiagnosticAnalyzer
    {
        public const string DiagnosticId = "HMD016";

        private static readonly DiagnosticDescriptor Rule = new(
            DiagnosticId,
            title: "exception of the platform",
            messageFormat:
                "This code makes a new {0} itself; call a static method of a type in Sources/Main/Exceptions, which holds the text "
                + "(ThrowIf...(condition), or a method that returns the exception for a switch or a ??)",
            category: "Design",
            defaultSeverity: DiagnosticSeverity.Warning,
            isEnabledByDefault: true,
            description: "An exception type of this library names the failure and holds its texts in one place.");

        public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } = [Rule];

        public override void Initialize(AnalysisContext context)
        {
            context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
            context.EnableConcurrentExecution();
            context.RegisterOperationAction(Analyze, OperationKind.ObjectCreation);
        }

        private static void Analyze(OperationAnalysisContext context)
        {
            var type = ((IObjectCreationOperation)context.Operation).Type;

            if (type is null
                || !ExceptionTypes.IsException(type)
                || SymbolEqualityComparer.Default.Equals(type.ContainingAssembly, context.Compilation.Assembly)
                || ExceptionTypes.IsErrorOfTheCaller(type)
                || (IsArgument(context.Operation) && ExceptionTypes.IsException(context.ContainingSymbol.ContainingType)))
            {
                return;
            }

            context.ReportDiagnostic(Diagnostic.Create(Rule, context.Operation.Syntax.GetLocation(), type.Name));
        }

        /// <summary>The object goes to a method or a constructor and is not thrown or returned.</summary>
        private static bool IsArgument(IOperation operation)
        {
            var parent = operation.Parent;

            while (parent is IConversionOperation)
            {
                parent = parent.Parent;
            }

            return parent is IArgumentOperation;
        }
    }
}
