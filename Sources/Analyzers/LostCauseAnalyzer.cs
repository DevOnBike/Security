using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// HMD004 - a catch block throws a new exception and does not give it the caught one.
    ///
    /// <para>This library translates the exceptions of its decoders into the documented types
    /// (<c>CryptographicException</c>, <c>FormatException</c>). The caller then sees where the new exception comes
    /// from; without the inner exception nobody can see what went wrong. Give the caught exception as the inner
    /// exception.</para>
    ///
    /// <para>The rule is silent when the block hands the caught exception on in another way, and when the new type
    /// has no constructor for an inner exception.</para>
    ///
    /// <para>Where the cause must NOT reach the caller (the text of the inner exception would tell an attacker which
    /// check failed), write <c>#pragma warning disable HMD004</c> with that reason.</para>
    /// </summary>
    [DiagnosticAnalyzer(LanguageNames.CSharp)]
    public sealed class LostCauseAnalyzer : DiagnosticAnalyzer
    {
        public const string DiagnosticId = "HMD004";

        private static readonly DiagnosticDescriptor Rule = new(
            DiagnosticId,
            title: "new exception without its cause",
            messageFormat: "This {0} loses the exception that the block caught - nobody can see the cause; give it as the inner exception",
            category: "Reliability",
            defaultSeverity: DiagnosticSeverity.Warning,
            isEnabledByDefault: true,
            description: "A new exception with no inner exception drops the message and the stack trace of the real error.");

        public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } = [Rule];

        public override void Initialize(AnalysisContext context)
        {
            context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
            context.EnableConcurrentExecution();
            context.RegisterOperationAction(Analyze, OperationKind.CatchClause);
        }

        private static void Analyze(OperationAnalysisContext context)
        {
            var clause = (ICatchClauseOperation)context.Operation;

            var lost = clause.Handler.Descendants()
                .OfType<IThrowOperation>()
                .Select(x => x.Exception is IConversionOperation conversion ? conversion.Operand : x.Exception)
                .OfType<IObjectCreationOperation>()
                .Where(x => TakesInnerException(x.Type))
                .ToList();

            // a `throw;` in another branch of the block does not help this branch
            if (lost.Count == 0 || CaughtException.IsHandedOn(clause))
            {
                return;
            }

            foreach (var creation in lost)
            {
                context.ReportDiagnostic(Diagnostic.Create(Rule, creation.Syntax.GetLocation(), creation.Type.Name));
            }
        }

        private static bool TakesInnerException(ITypeSymbol type)
        {
            return type is INamedTypeSymbol named
                && named.InstanceConstructors.Any(x => x.DeclaredAccessibility == Accessibility.Public
                    && x.Parameters.Any(p => IsException(p.Type)));
        }

        // not ToDisplayString(): .NET marks the parameter as nullable, and the text is then "System.Exception?"
        private static bool IsException(ITypeSymbol type)
        {
            return type is { Name: "Exception", ContainingNamespace: { Name: "System", ContainingNamespace.IsGlobalNamespace: true } };
        }
    }
}
