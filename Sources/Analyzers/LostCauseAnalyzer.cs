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
    /// <para>The new exception is made with <c>new</c> or by a static method of its type
    /// (<c>throw MalformedPdfException.NotReadable(exception)</c>), which is the form of the exceptions of this library.</para>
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
                .Select(Raised)
                .Where(x => x is not null && IsNewWithoutCause(x))
                .ToList();

            // a `throw;` in another branch of the block does not help this branch
            if (lost.Count == 0 || CaughtException.IsHandedOn(clause))
            {
                return;
            }

            foreach (var creation in lost)
            {
                // a ThrowIf method returns nothing: the type is the one that declares it
                var type = creation is IInvocationOperation call ? call.TargetMethod.ContainingType : creation.Type;

                context.ReportDiagnostic(Diagnostic.Create(Rule, creation.Syntax.GetLocation(), type.Name));
            }
        }

        /// <summary>The operand of a <c>throw</c>, or a call of a method such as <c>ThrowIfNoPage</c>, which throws itself.</summary>
        private static IOperation Raised(IOperation operation)
        {
            return operation switch
            {
                IThrowOperation { Exception: IConversionOperation conversion } => conversion.Operand,
                IThrowOperation thrown => thrown.Exception,
                IInvocationOperation { TargetMethod: { IsStatic: true, ReturnsVoid: true } method } call
                    when ExceptionTypes.IsException(method.ContainingType) && !ExceptionTypes.IsErrorOfTheCaller(method.ContainingType) => call,
                _ => null
            };
        }

        private static bool IsNewWithoutCause(IOperation exception)
        {
            return exception switch
            {
                IObjectCreationOperation creation => TakesInnerException(creation.Type, x => x == Accessibility.Public),
                // a static method of an exception type: its constructor is private, and the method is the way to it
                IInvocationOperation { TargetMethod: { IsStatic: true } method } => ExceptionTypes.IsException(method.ContainingType)
                    && TakesInnerException(method.ContainingType, _ => true),
                _ => false
            };
        }

        private static bool TakesInnerException(ITypeSymbol type, Func<Accessibility, bool> canCall)
        {
            return type is INamedTypeSymbol named
                && named.InstanceConstructors.Any(x => canCall(x.DeclaredAccessibility) && x.Parameters.Any(p => IsException(p.Type)));
        }

        // not ToDisplayString(): .NET marks the parameter as nullable, and the text is then "System.Exception?"
        private static bool IsException(ITypeSymbol type)
        {
            return type is { Name: "Exception", ContainingNamespace: { Name: "System", ContainingNamespace.IsGlobalNamespace: true } };
        }
    }
}
