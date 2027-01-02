using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// HMD017 - an exception type of this library lets other code give its text.
    ///
    /// <para>The texts of an exception are in its type and nowhere else: a reader finds all of them in one file, two places with
    /// the same failure cannot say it in two ways, and a review of what an exception tells an attacker reads one file.
    /// So each constructor is private, and a static method (<c>ThrowIf...</c>) makes the exception.</para>
    ///
    /// <para>Reported: a constructor that is not private, also the one that the compiler adds to a class without a
    /// constructor, and a parameter with the name <c>message</c> or <c>text</c> of a method that other code can call. A
    /// parameter that is a fact for the text (an offset, an object number, the name of a filter) is correct.</para>
    /// </summary>
    [DiagnosticAnalyzer(LanguageNames.CSharp)]
    public sealed class ExceptionTextAnalyzer : DiagnosticAnalyzer
    {
        public const string DiagnosticId = "HMD017";

        private static readonly DiagnosticDescriptor Rule = new(
            DiagnosticId,
            title: "exception text from outside its type",
            messageFormat: "{0} of '{1}' lets other code give the text of the exception; {2}",
            category: "Design",
            defaultSeverity: DiagnosticSeverity.Warning,
            isEnabledByDefault: true,
            description: "The texts of an exception of this library are in its type. Each constructor is private, and a static method makes the exception.");

        public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } = [Rule];

        public override void Initialize(AnalysisContext context)
        {
            context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
            context.EnableConcurrentExecution();
            context.RegisterSymbolAction(AnalyzeType, SymbolKind.NamedType);
        }

        private static void AnalyzeType(SymbolAnalysisContext context)
        {
            var type = (INamedTypeSymbol)context.Symbol;

            if (type.TypeKind != TypeKind.Class || !ExceptionTypes.IsException(type))
            {
                return;
            }

            foreach (var constructor in type.InstanceConstructors.Where(x => x.DeclaredAccessibility != Accessibility.Private))
            {
                Report(constructor, constructor.IsImplicitlyDeclared ? "The default constructor" : "A constructor", "make each constructor private");
            }

            foreach (var method in type.GetMembers().OfType<IMethodSymbol>())
            {
                if (method.MethodKind != MethodKind.Ordinary || method.DeclaredAccessibility == Accessibility.Private)
                {
                    continue;
                }

                foreach (var parameter in method.Parameters.Where(x => x.Type.SpecialType == SpecialType.System_String && x.Name is "message" or "text"))
                {
                    Report(parameter, $"The parameter '{parameter.Name}' of '{method.Name}'", "write the text in the method and take only the facts");
                }
            }

            void Report(ISymbol symbol, string what, string correction)
            {
                var location = symbol.Locations.FirstOrDefault(x => x.IsInSource) ?? type.Locations.FirstOrDefault(x => x.IsInSource);

                context.ReportDiagnostic(Diagnostic.Create(Rule, location, what, type.Name, correction));
            }
        }
    }
}
