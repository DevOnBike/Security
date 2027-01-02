using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// HMD008 - a <c>SafeByteArray</c> in a field, in a property that stores it, or in a signature that a caller of
    /// the library sees.
    ///
    /// <para><c>SafeByteArray</c> is a struct over one array. Each assignment and each argument makes a copy of
    /// the struct, and a copy does not know that another copy was disposed: a key that is read after that
    /// <c>Dispose</c> is a key of zeros, and the cipher works with it without an error. The type is for a buffer
    /// inside one method, with <c>using</c>. A key that lives with an object belongs in a <c>ProtectedSecret</c>,
    /// and a key that crosses the public surface is an <c>ISecret</c>.</para>
    ///
    /// <para>The rule reports a field (also of a tuple, an array or a generic type with it), a property with a
    /// backing field, and for a member that is visible outside the assembly a parameter, a return value and the
    /// type of a property. A private or internal method can return a buffer to its caller: the caller then holds
    /// it with <c>using</c> (HMD007 reads that). The members of <c>SafeByteArray</c> itself are not reported.</para>
    ///
    /// <para>Limit: a public delegate type and a local that a lambda captures are not read.</para>
    /// </summary>
    [DiagnosticAnalyzer(LanguageNames.CSharp)]
    public sealed class SecretBufferInMemberAnalyzer : DiagnosticAnalyzer
    {
        public const string DiagnosticId = "HMD008";

        private static readonly DiagnosticDescriptor Rule = new(
            DiagnosticId,
            title: "SafeByteArray outside one method",
            messageFormat:
                "{0} is a SafeByteArray, and a copy of that struct does not know that another copy was wiped: "
                + "the key is then zeros; hold the key in a ProtectedSecret or take it as ISecret, and make the "
                + "buffer in the method that uses it",
            category: "Security",
            defaultSeverity: DiagnosticSeverity.Warning,
            isEnabledByDefault: true,
            description:
                "SafeByteArray is a buffer for one method. In a field, a stored property or a public signature a "
                + "copy of the struct outlives the wipe of another copy.");

        public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } = [Rule];

        public override void Initialize(AnalysisContext context)
        {
            context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
            context.EnableConcurrentExecution();
            context.RegisterCompilationStartAction(OnCompilationStart);
        }

        private static void OnCompilationStart(CompilationStartAnalysisContext context)
        {
            var buffer = SecretTypes.From(context.Compilation).SafeByteArray;

            if (buffer == null)
            {
                return;
            }

            context.RegisterSymbolAction(x => AnalyzeField(x, buffer), SymbolKind.Field);
            context.RegisterSymbolAction(x => AnalyzeProperty(x, buffer), SymbolKind.Property);
            context.RegisterSymbolAction(x => AnalyzeMethod(x, buffer), SymbolKind.Method);
        }

        private static void AnalyzeField(SymbolAnalysisContext context, INamedTypeSymbol buffer)
        {
            var field = (IFieldSymbol)context.Symbol;

            // the backing field of a property is reported at the property
            if (field.IsImplicitlyDeclared || IsOwnMember(field, buffer) || !Mentions(field.Type, buffer))
            {
                return;
            }

            Report(context, field, "The field '" + field.Name + "'");
        }

        private static void AnalyzeProperty(SymbolAnalysisContext context, INamedTypeSymbol buffer)
        {
            var property = (IPropertySymbol)context.Symbol;

            if (IsOwnMember(property, buffer) || !Mentions(property.Type, buffer))
            {
                return;
            }

            var stored = property.ContainingType.GetMembers().OfType<IFieldSymbol>()
                .Any(x => SymbolEqualityComparer.Default.Equals(x.AssociatedSymbol, property));

            if (stored || IsVisibleOutside(property))
            {
                Report(context, property, "The property '" + property.Name + "'");
            }
        }

        private static void AnalyzeMethod(SymbolAnalysisContext context, INamedTypeSymbol buffer)
        {
            var method = (IMethodSymbol)context.Symbol;

            // class K(SafeByteArray key): a parameter that a member reads is a field of the object, whoever sees the
            // type. A record makes a property of it, which is reported as a property.
            var primary = method.MethodKind == MethodKind.Constructor
                && !method.ContainingType.IsRecord
                && method.DeclaringSyntaxReferences.Any(x => x.GetSyntax(context.CancellationToken) is Microsoft.CodeAnalysis.CSharp.Syntax.TypeDeclarationSyntax);

            // an accessor is reported at its property
            if (method.AssociatedSymbol != null || IsOwnMember(method, buffer) || (!primary && !IsVisibleOutside(method)))
            {
                return;
            }

            var name = method.MethodKind == MethodKind.Constructor ? method.ContainingType.Name : method.Name;

            if (Mentions(method.ReturnType, buffer))
            {
                Report(context, method, "The return value of '" + name + "'");
            }

            foreach (var parameter in method.Parameters.Where(x => Mentions(x.Type, buffer)))
            {
                Report(context, parameter, "The parameter '" + parameter.Name + "' of '" + name + "'");
            }
        }

        private static void Report(SymbolAnalysisContext context, ISymbol symbol, string what)
        {
            var location = symbol.Locations.FirstOrDefault(x => x.IsInSource);

            if (location != null)
            {
                context.ReportDiagnostic(Diagnostic.Create(Rule, location, what));
            }
        }

        private static bool IsOwnMember(ISymbol member, INamedTypeSymbol buffer)
        {
            return SymbolEqualityComparer.Default.Equals(member.ContainingType?.OriginalDefinition, buffer);
        }

        /// <summary>The type is the buffer, or an array, a nullable, a tuple or a generic type that holds it.</summary>
        private static bool Mentions(ITypeSymbol type, INamedTypeSymbol buffer)
        {
            switch (type)
            {
                case IArrayTypeSymbol array:
                    return Mentions(array.ElementType, buffer);

                case INamedTypeSymbol named:
                    return SymbolEqualityComparer.Default.Equals(named.OriginalDefinition, buffer)
                        || named.TypeArguments.Any(x => Mentions(x, buffer));

                default:
                    return false;
            }
        }

        /// <summary>A caller in another assembly can name the member: it and every type around it are public or protected.</summary>
        private static bool IsVisibleOutside(ISymbol symbol)
        {
            for (var current = symbol; current != null && current.Kind != SymbolKind.Namespace; current = current.ContainingSymbol)
            {
                if (current.DeclaredAccessibility is not (Accessibility.Public or Accessibility.Protected or Accessibility.ProtectedOrInternal))
                {
                    return false;
                }
            }

            return true;
        }
    }
}
