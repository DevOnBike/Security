using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// HMD013 - a method or a local function whose name starts with <c>Try</c> does not return <c>bool</c>.
    ///
    /// <para>In the classes of the platform a <c>Try</c> method returns <c>bool</c>, and a reader takes the name
    /// for that promise: the call does not throw for the expected failure, and the result says which case it was.
    /// A method with that name that returns an object or <c>null</c> makes the reader look for a flag that does not
    /// exist. Give such a method the name of what it does (<c>Allocate</c>, <c>Find</c>) and let the return type
    /// say that the result can be absent (<c>SecretPages?</c>, <c>int?</c>). A <c>Try</c> method that is awaited
    /// returns <c>Task&lt;bool&gt;</c> or <c>ValueTask&lt;bool&gt;</c>.</para>
    ///
    /// <para>Not reported: an override and an implementation of an interface member, because another type gives
    /// them the signature. The name is read by its letters: <c>Try</c>, then an upper-case letter or a digit or the
    /// end of the name, so <c>Trygve</c> is not a <c>Try</c> method.</para>
    /// </summary>
    [DiagnosticAnalyzer(LanguageNames.CSharp)]
    public sealed class TryWithoutBoolAnalyzer : DiagnosticAnalyzer
    {
        public const string DiagnosticId = "HMD013";

        private static readonly DiagnosticDescriptor Rule = new(
            DiagnosticId,
            title: "Try method that does not return bool",
            messageFormat:
                "'{0}' has the name of a Try method and returns '{1}'; a Try method returns bool, so give it {2}",
            category: "Design",
            defaultSeverity: DiagnosticSeverity.Warning,
            isEnabledByDefault: true,
            description:
                "The prefix Try is the promise of a bool result. A method that returns a value has another name, and a nullable return type says that the value can be absent.");

        public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } = [Rule];

        public override void Initialize(AnalysisContext context)
        {
            context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
            context.EnableConcurrentExecution();
            context.RegisterSymbolAction(AnalyzeMethod, SymbolKind.Method);
            context.RegisterOperationAction(AnalyzeLocalFunction, OperationKind.LocalFunction);
        }

        private static void AnalyzeMethod(SymbolAnalysisContext context)
        {
            var method = (IMethodSymbol)context.Symbol;

            // a partial method comes here once for each of its two parts: the part without a body is the one that is read
            if (method.MethodKind != MethodKind.Ordinary || method.IsImplicitlyDeclared || method.PartialDefinitionPart != null || IsGiven(method))
            {
                return;
            }

            Report(method, context.ReportDiagnostic);
        }

        private static void AnalyzeLocalFunction(OperationAnalysisContext context)
        {
            Report(((ILocalFunctionOperation)context.Operation).Symbol, context.ReportDiagnostic);
        }

        private static void Report(IMethodSymbol method, Action<Diagnostic> report)
        {
            var name = method.Name;

            if (!HasTheName(name) || ReturnsBool(method.ReturnType))
            {
                return;
            }

            var location = method.Locations.FirstOrDefault(x => x.IsInSource);

            if (location != null)
            {
                var returned = method.ReturnsVoid ? "void" : method.ReturnType.ToDisplayString(SymbolDisplayFormat.MinimallyQualifiedFormat);

                var advice = method.ReturnsVoid
                    ? "a name that says what it does"
                    : "a name without the prefix, and a return type that can be null where the result can be absent";

                report(Diagnostic.Create(Rule, location, name, returned, advice));
            }
        }

        private static bool HasTheName(string name)
        {
            return name.StartsWith("Try", StringComparison.Ordinal)
                && (name.Length == 3 || char.IsUpper(name[3]) || char.IsDigit(name[3]));
        }

        private static bool ReturnsBool(ITypeSymbol type)
        {
            if (type.SpecialType == SpecialType.System_Boolean)
            {
                return true;
            }

            return type is INamedTypeSymbol { Name: "Task" or "ValueTask", TypeArguments.Length: 1 } task
                && task.ContainingNamespace?.ToDisplayString() == "System.Threading.Tasks"
                && task.TypeArguments[0].SpecialType == SpecialType.System_Boolean;
        }

        /// <summary>A base class or an interface gives the signature.</summary>
        private static bool IsGiven(IMethodSymbol method)
        {
            if (method.IsOverride || method.ExplicitInterfaceImplementations.Length > 0)
            {
                return true;
            }

            var type = method.ContainingType;

            return type != null
                && type.AllInterfaces
                    .SelectMany(x => x.GetMembers(method.Name))
                    .Any(x => SymbolEqualityComparer.Default.Equals(type.FindImplementationForInterfaceMember(x), method));
        }
    }
}
