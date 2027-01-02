using System.Collections.Immutable;
using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// HMD015 - the text of a <c>DebuggerDisplay</c> attribute is not one private property or field of the type that has
    /// the attribute.
    ///
    /// <para>The text of the attribute is code in a string: <c>"Length = {Length}, Protection = {Protection}"</c>. The
    /// compiler does not read it, so a name that was changed or an expression that is wrong shows an error in the
    /// debugger, and nobody sees it in a build. The expression evaluator of the debugger also runs each expression
    /// itself. With <c>[DebuggerDisplay("{DebuggerDisplay,nq}")]</c> and a private property of that name the text is
    /// ordinary code: the compiler checks it, and it is one place to read when the question is what a debugger shows of
    /// an object that holds a secret. The platform writes its own types in this form.</para>
    ///
    /// <para>The correct text is <c>{Name}</c> or <c>{Name,nq}</c> (<c>nq</c>: no quotation marks), where the type itself
    /// declares a private property or a private field <c>Name</c>. A name that does not exist, a member that is not
    /// private, a member of a base type, a method, text around the braces and a second expression are reported. The named
    /// arguments <c>Name</c> and <c>Type</c> of the attribute can be plain text; with braces in them the same rule
    /// holds.</para>
    ///
    /// <para>The rule reads a class, a record and a struct. It does not read the attribute on an enum, a delegate, an
    /// assembly, a property or a field: the first three cannot declare the member.</para>
    /// </summary>
    [DiagnosticAnalyzer(LanguageNames.CSharp)]
    public sealed class DebuggerDisplayAnalyzer : DiagnosticAnalyzer
    {
        public const string DiagnosticId = "HMD015";

        // one expression that is one name, and the format specifiers of the debugger after a comma
        private static readonly Regex OneMember = new(@"^\{\s*(?<name>[\p{L}_][\p{L}\p{Nd}_]*)\s*(,[^{}]*)?\}$", RegexOptions.CultureInvariant);

        private static readonly DiagnosticDescriptor Rule = new(
            DiagnosticId,
            title: "DebuggerDisplay without a private member",
            messageFormat:
                "The DebuggerDisplay of '{0}' is \"{1}\"; name one private property or field of '{0}' there and nothing "
                + "else, for example \"{{DebuggerDisplay,nq}}\"",
            category: "Design",
            defaultSeverity: DiagnosticSeverity.Warning,
            isEnabledByDefault: true,
            description:
                "The compiler does not read the text of the attribute. A private property makes it ordinary code, in one place.");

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

            if (type.TypeKind is not (TypeKind.Class or TypeKind.Struct))
            {
                return;
            }

            foreach (var attribute in type.GetAttributes())
            {
                if (attribute.AttributeClass?.ToDisplayString() != "System.Diagnostics.DebuggerDisplayAttribute")
                {
                    continue;
                }

                var location = attribute.ApplicationSyntaxReference?.GetSyntax(context.CancellationToken).GetLocation();

                foreach (var text in WrongTexts(type, attribute))
                {
                    context.ReportDiagnostic(Diagnostic.Create(Rule, location, type.Name, text));
                }
            }
        }

        private static IEnumerable<string> WrongTexts(INamedTypeSymbol type, AttributeData attribute)
        {
            foreach (var argument in attribute.ConstructorArguments)
            {
                var text = argument.Value as string ?? string.Empty;

                if (!IsPrivateMember(type, text))
                {
                    yield return text;
                }
            }

            foreach (var argument in attribute.NamedArguments)
            {
                // Target and TargetTypeName name a type and show nothing
                if (argument.Key is "Name" or "Type"
                    && argument.Value.Value is string text
                    && text.Contains("{")
                    && !IsPrivateMember(type, text))
                {
                    yield return text;
                }
            }
        }

        private static bool IsPrivateMember(INamedTypeSymbol type, string text)
        {
            var match = OneMember.Match(text);

            return match.Success
                && type.GetMembers(match.Groups["name"].Value)
                    .Any(x => x.DeclaredAccessibility == Accessibility.Private && x is (IFieldSymbol or IPropertySymbol { GetMethod: not null }));
        }
    }
}
