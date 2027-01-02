using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// HMD012 - a method, a local function or a delegate of this repository declares an <c>out</c> parameter.
    ///
    /// <para>An <c>out</c> parameter has a value on every path, also on the path that failed: the compiler demands
    /// an assignment, and the method writes <c>default</c>. A caller that does not test the returned flag then
    /// reads <c>0</c>, <c>false</c> or <c>null</c> as if it were a result, and in a validator <c>false</c> is often
    /// the answer that lets a document pass. The results of one call also travel apart: nothing keeps a caller
    /// from pairing the value of one call with the flag of another. Return the value instead: <c>null</c> (a
    /// nullable value type for a struct) for no value, and one type or one tuple for several results. The caller
    /// then cannot reach a value without a decision about its absence.</para>
    ///
    /// <para>Not reported, because the signature is not a choice of this code: a declaration of a call of the
    /// operating system (<c>LibraryImport</c>, <c>DllImport</c>, <c>extern</c>), an override, an implementation
    /// of an interface member, and <c>Deconstruct</c>, which the language requires with <c>out</c>. A member of an
    /// interface of this repository is reported at the interface. A lambda is not read: its parameters come from its
    /// delegate type.</para>
    ///
    /// <para>The rule reads declarations only. A call of a method of the platform with <c>out</c>
    /// (<c>TryGetValue</c>, <c>int.TryParse</c>) is not reported; keep its result inside the method that makes the
    /// call. <c>ref</c> and <c>in</c> parameters are not reported.</para>
    /// </summary>
    [DiagnosticAnalyzer(LanguageNames.CSharp)]
    public sealed class OutParameterAnalyzer : DiagnosticAnalyzer
    {
        public const string DiagnosticId = "HMD012";

        private static readonly DiagnosticDescriptor Rule = new(
            DiagnosticId,
            title: "out parameter",
            messageFormat:
                "'{0}' gives a result through the out parameter '{1}', which holds a default also after a failure; "
                + "return the value (null for no value), or one type that holds all results",
            category: "Design",
            defaultSeverity: DiagnosticSeverity.Warning,
            isEnabledByDefault: true,
            description:
                "A result in an out parameter can be read without a test of the returned flag, and it is a default "
                + "value after a failure. A returned value that can be null makes the caller decide.");

        public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } = [Rule];

        public override void Initialize(AnalysisContext context)
        {
            context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
            context.EnableConcurrentExecution();
            context.RegisterSymbolAction(AnalyzeMethod, SymbolKind.Method);
            context.RegisterSymbolAction(AnalyzeType, SymbolKind.NamedType);
            context.RegisterOperationAction(AnalyzeLocalFunction, OperationKind.LocalFunction);
        }

        private static void AnalyzeMethod(SymbolAnalysisContext context)
        {
            var method = (IMethodSymbol)context.Symbol;

            // a partial method comes here once for each of its two parts: the part without a body is the one that is read
            if (method.IsImplicitlyDeclared || method.PartialDefinitionPart != null || IsGiven(method))
            {
                return;
            }

            Report(method, context.ReportDiagnostic);
        }

        private static void AnalyzeType(SymbolAnalysisContext context)
        {
            var type = (INamedTypeSymbol)context.Symbol;

            // the Invoke method of a delegate is not declared in source, so no method action comes for it
            if (type.TypeKind == TypeKind.Delegate && type.DelegateInvokeMethod is { } invoke)
            {
                foreach (var parameter in invoke.Parameters.Where(x => x.RefKind == RefKind.Out))
                {
                    var location = parameter.Locations.FirstOrDefault(x => x.IsInSource) ?? type.Locations.FirstOrDefault(x => x.IsInSource);

                    if (location != null)
                    {
                        context.ReportDiagnostic(Diagnostic.Create(Rule, location, type.Name, parameter.Name));
                    }
                }
            }
        }

        private static void AnalyzeLocalFunction(OperationAnalysisContext context)
        {
            var function = ((ILocalFunctionOperation)context.Operation).Symbol;

            if (!IsDeconstruct(function))
            {
                Report(function, context.ReportDiagnostic);
            }
        }

        private static void Report(IMethodSymbol method, Action<Diagnostic> report)
        {
            var name = method.MethodKind == MethodKind.Constructor ? method.ContainingType.Name : method.Name;

            foreach (var parameter in method.Parameters.Where(x => x.RefKind == RefKind.Out))
            {
                var location = parameter.Locations.FirstOrDefault(x => x.IsInSource);

                if (location != null)
                {
                    report(Diagnostic.Create(Rule, location, name, parameter.Name));
                }
            }
        }

        /// <summary>The signature is not a choice of this method: the system, a base class, an interface or the language gives it.</summary>
        private static bool IsGiven(IMethodSymbol method)
        {
            if (method.MethodKind is not (MethodKind.Ordinary or MethodKind.Constructor or MethodKind.UserDefinedOperator or MethodKind.Conversion))
            {
                return true; // an accessor, a lambda, the Invoke of a delegate: read elsewhere or not at all
            }

            if (method.IsExtern
                || method.GetDllImportData() != null
                || method.GetAttributes().Any(x => x.AttributeClass?.Name is "LibraryImportAttribute" or "DllImportAttribute"))
            {
                return true;
            }

            if (method.IsOverride || method.ExplicitInterfaceImplementations.Length > 0 || IsDeconstruct(method))
            {
                return true;
            }

            var type = method.ContainingType;

            return type != null
                && type.AllInterfaces
                    .SelectMany(x => x.GetMembers(method.Name))
                    .Any(x => SymbolEqualityComparer.Default.Equals(type.FindImplementationForInterfaceMember(x), method));
        }

        private static bool IsDeconstruct(IMethodSymbol method)
        {
            return method.Name == "Deconstruct"
                && method.ReturnsVoid
                && method.Parameters.Length > 0
                && method.Parameters.All(x => x.RefKind == RefKind.Out || (x.Ordinal == 0 && method.IsExtensionMethod));
        }
    }
}
