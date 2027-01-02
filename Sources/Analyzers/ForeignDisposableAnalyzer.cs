using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// HMD022 - a method that a caller of the library sees disposes what the caller gave it.
    ///
    /// <para>The caller made the stream, the certificate or the key, and uses it again after the call: the second document
    /// then fails with an <c>ObjectDisposedException</c> that points to the wrong place. The rule reads the methods and
    /// constructors that are <c>public</c> or <c>protected</c> in a visible type. It reports:</para>
    ///
    /// <list type="bullet">
    /// <item><c>input.Dispose()</c>, <c>using (input)</c> and <c>using var x = input;</c> for a parameter, and the same for a
    /// property of a parameter (<c>options.Certificate.Dispose()</c>);</item>
    /// <item>a <c>using</c> of an object that closes the stream under it: <c>new StreamReader(input)</c>,
    /// <c>new CryptoStream(input, ...)</c>, <c>new GZipStream(input, ...)</c>, and each other type that has a constructor with
    /// <c>leaveOpen</c>, when the call does not pass <c>leaveOpen: true</c>.</item>
    /// </list>
    ///
    /// <para>Limits: a parameter that the method assigns again, a local that got the parameter, a field that holds it, and a
    /// type that closes its stream and has no <c>leaveOpen</c> (<c>BufferedStream</c>) are not seen. A method whose contract
    /// is to take the object over needs a pragma, and a sentence in its documentation.</para>
    /// </summary>
    [DiagnosticAnalyzer(LanguageNames.CSharp)]
    public sealed class ForeignDisposableAnalyzer : DiagnosticAnalyzer
    {
        public const string DiagnosticId = "HMD022";

        private static readonly DiagnosticDescriptor Rule = new(
            DiagnosticId,
            title: "a method disposes an object of its caller",
            messageFormat: "'{0}' belongs to the caller of this method, and {1}",
            category: "Reliability",
            defaultSeverity: DiagnosticSeverity.Warning,
            isEnabledByDefault: true,
            description: "The caller made the object and can use it after the call. A wrapper around a stream of the caller gets leaveOpen: true.");

        public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } = [Rule];

        public override void Initialize(AnalysisContext context)
        {
            context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
            context.EnableConcurrentExecution();
            context.RegisterCompilationStartAction(OnCompilationStart);
        }

        private static void OnCompilationStart(CompilationStartAnalysisContext context)
        {
            var disposables = Disposables.From(context.Compilation);

            context.RegisterOperationAction(x => Analyze(x, disposables), OperationKind.Invocation, OperationKind.Using, OperationKind.UsingDeclaration);
        }

        private static void Analyze(OperationAnalysisContext context, Disposables disposables)
        {
            foreach (var released in Released(context.Operation))
            {
                if (GivenBy(released, context.ContainingSymbol, disposables) is { } given)
                {
                    Report(context, released, given, "the method disposes it");
                }
                else if (Operations.Unwrap(released) is IObjectCreationOperation wrapper && ClosesItsStream(wrapper))
                {
                    var stream = wrapper.Arguments.Select(x => GivenBy(x.Value, context.ContainingSymbol, disposables)).FirstOrDefault(x => x != null);

                    if (stream != null)
                    {
                        Report(context, released, stream, $"the '{wrapper.Type.Name}' closes it; pass 'leaveOpen: true'");
                    }
                }
            }
        }

        private static IEnumerable<IOperation> Released(IOperation operation)
        {
            switch (operation)
            {
                case IInvocationOperation call when Disposables.IsRelease(call):
                    return [Disposables.Released(call)];

                case IUsingOperation { Resources: IVariableDeclarationGroupOperation group }:
                    return Values(group);

                case IUsingOperation statement:
                    return [statement.Resources];

                case IUsingDeclarationOperation declaration:
                    return Values(declaration.DeclarationGroup);

                default:
                    return [];
            }
        }

        private static IEnumerable<IOperation> Values(IVariableDeclarationGroupOperation group)
        {
            return group.Declarations.SelectMany(x => x.Declarators).Select(x => x.GetVariableInitializer()?.Value).Where(x => x != null);
        }

        /// <summary>
        /// The name of the parameter that <paramref name="value"/> is, or whose property or field it is. A call in between
        /// makes another object.
        /// </summary>
        private static string GivenBy(IOperation value, ISymbol containing, Disposables disposables)
        {
            value = Operations.Unwrap(value);

            if (value == null || !disposables.Is(value.Type) || !IsSeenByACaller(containing))
            {
                return null;
            }

            var names = new Stack<string>();

            while (value is IMemberReferenceOperation { Instance: not null } member)
            {
                names.Push(member.Member.Name);
                value = Operations.Unwrap(member.Instance);

                if (value is IConditionalAccessInstanceOperation placeholder)
                {
                    value = Operations.Unwrap(Disposables.BeforeTheQuestionMark(placeholder));
                }
            }

            if (value is not IParameterReferenceOperation given
                || !SymbolEqualityComparer.Default.Equals(given.Parameter.ContainingSymbol, containing)
                || IsAssigned(given))
            {
                return null;
            }

            names.Push(given.Parameter.Name);

            return string.Join(".", names);
        }

        private static bool IsSeenByACaller(ISymbol member)
        {
            if (member is not IMethodSymbol method || method.Name.StartsWith("Dispose", StringComparison.Ordinal))
            {
                return false;
            }

            for (ISymbol symbol = method; symbol is IMethodSymbol or INamedTypeSymbol; symbol = symbol.ContainingType)
            {
                if (symbol.DeclaredAccessibility is not (Accessibility.Public or Accessibility.Protected or Accessibility.ProtectedOrInternal))
                {
                    return false;
                }
            }

            return true;
        }

        private static bool IsAssigned(IParameterReferenceOperation given)
        {
            IOperation body = given;

            while (body.Parent != null)
            {
                body = body.Parent;
            }

            return body.Descendants().OfType<IAssignmentOperation>()
                .Any(x => x.Target is IParameterReferenceOperation target && SymbolEqualityComparer.Default.Equals(target.Parameter, given.Parameter));
        }

        /// <summary>The type has a constructor with <c>leaveOpen</c>, and this call does not set it to <c>true</c> or to a value of its own.</summary>
        private static bool ClosesItsStream(IObjectCreationOperation wrapper)
        {
            if (wrapper.Arguments.FirstOrDefault(x => x.Parameter?.Name == "leaveOpen") is { } leaveOpen)
            {
                return leaveOpen.Value.ConstantValue is { HasValue: true, Value: false };
            }

            return wrapper.Type is INamedTypeSymbol type && type.InstanceConstructors.Any(x => x.Parameters.Any(p => p.Name == "leaveOpen"));
        }

        private static void Report(OperationAnalysisContext context, IOperation at, string given, string then)
        {
            context.ReportDiagnostic(Diagnostic.Create(Rule, at.Syntax.GetLocation(), given, then));
        }
    }
}
