#nullable enable

using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// HMD014 - a method, a local function or a property returns <c>null</c>, and its return type is not a
    /// nullable type (<c>T?</c>).
    ///
    /// <para>The return type is what a caller reads. Where it is <c>string</c> and the method returns
    /// <c>null</c> on one path, the caller learns that from a comment or from an exception. With <c>string?</c>
    /// the compiler tells each caller in a nullable context that it must decide about the absent value.</para>
    ///
    /// <para>The compiler has this check itself (CS8603), but only in code with nullable reference types on, and
    /// there it is a warning. This rule also reads code where they are off, so it is the rule that brings a file
    /// into the nullable context: the correction is <c>#nullable enable</c> in the file and <c>?</c> on the
    /// type. A method that is awaited returns <c>Task&lt;T?&gt;</c> or <c>ValueTask&lt;T?&gt;</c>.</para>
    ///
    /// <para>What counts as a returned <c>null</c>: the literal, <c>default</c> of a reference type, and either of
    /// them in a branch of <c>?:</c>, in an arm of a <c>switch</c> expression or on the right of <c>??</c>. The
    /// rule does not follow a variable: <c>string text = null; return text;</c> is for the compiler (CS8603,
    /// CS8600) once the file is in the nullable context.</para>
    ///
    /// <para>Not reported: a lambda, whose return type its delegate gives; an override and an implementation of an
    /// interface member whose base declaration is in another assembly; a return type that is a type parameter
    /// without the <c>class</c> constraint.</para>
    /// </summary>
    [DiagnosticAnalyzer(LanguageNames.CSharp)]
    public sealed class NullWithoutNullableReturnAnalyzer : DiagnosticAnalyzer
    {
        public const string DiagnosticId = "HMD014";

        private static readonly DiagnosticDescriptor Rule = new(
            DiagnosticId,
            title: "null from a method whose return type is not nullable",
            messageFormat: "'{0}' returns null, and its return type '{1}' does not say so; write '{2}'{3}",
            category: "Design",
            defaultSeverity: DiagnosticSeverity.Warning,
            isEnabledByDefault: true,
            description:
                "A method that can return null has a nullable return type, so the compiler makes each caller decide about the absent value.");

        public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } = [Rule];

        public override void Initialize(AnalysisContext context)
        {
            context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
            context.EnableConcurrentExecution();
            context.RegisterOperationBlockAction(Analyze);
        }

        private static void Analyze(OperationBlockAnalysisContext context)
        {
            if (context.OwningSymbol is not IMethodSymbol member)
            {
                return; // the initializer of a field or of a property returns nothing
            }

            var reported = new HashSet<ISymbol>(SymbolEqualityComparer.Default);

            foreach (var returned in context.OperationBlocks.SelectMany(x => x.DescendantsAndSelf()).OfType<IReturnOperation>())
            {
                if (returned.ReturnedValue == null || !IsNull(returned.ReturnedValue))
                {
                    continue;
                }

                var function = FunctionOf(returned, member);

                if (function == null || !reported.Add(function) || !MustSayIt(function, context.Compilation))
                {
                    continue;
                }

                var named = function.AssociatedSymbol ?? function;
                var location = named.Locations.FirstOrDefault(x => x.IsInSource) ?? returned.Syntax.GetLocation();
                var annotations = returned.SemanticModel != null
                    && (returned.SemanticModel.GetNullableContext(returned.Syntax.SpanStart) & NullableContext.AnnotationsEnabled) != 0;

                context.ReportDiagnostic(Diagnostic.Create(
                    Rule,
                    location,
                    named.Name,
                    function.ReturnType.ToDisplayString(SymbolDisplayFormat.MinimallyQualifiedFormat),
                    Corrected(function.ReturnType),
                    annotations ? string.Empty : ", with '#nullable enable' in this file"));
            }
        }

        /// <summary>The method, accessor or local function that this <c>return</c> leaves; null inside a lambda.</summary>
        private static IMethodSymbol? FunctionOf(IOperation operation, IMethodSymbol member)
        {
            for (var parent = operation.Parent; parent != null; parent = parent.Parent)
            {
                switch (parent)
                {
                    case IAnonymousFunctionOperation:
                        return null;

                    case ILocalFunctionOperation local:
                        return local.Symbol;
                }
            }

            return member;
        }

        private static bool IsNull(IOperation value)
        {
            value = Operations.Unwrap(value);

            switch (value)
            {
                case ILiteralOperation { ConstantValue: { HasValue: true, Value: null } }:
                    return true;

                case IDefaultValueOperation { Type.IsReferenceType: true }:
                    return true;

                case IConditionalOperation conditional:
                    return IsNull(conditional.WhenTrue) || (conditional.WhenFalse != null && IsNull(conditional.WhenFalse));

                case ISwitchExpressionOperation choice:
                    return choice.Arms.Any(x => IsNull(x.Value));

                case ICoalesceOperation coalesce:
                    return IsNull(coalesce.WhenNull);

                default:
                    return false;
            }
        }

        private static bool MustSayIt(IMethodSymbol function, Compilation compilation)
        {
            if (function.MethodKind is MethodKind.AnonymousFunction or MethodKind.Constructor or MethodKind.StaticConstructor or MethodKind.Destructor)
            {
                return false;
            }

            var type = Result(function.ReturnType);

            if (type == null || !type.IsReferenceType || type.NullableAnnotation == NullableAnnotation.Annotated)
            {
                return false;
            }

            return !IsGivenByAnotherAssembly(function, compilation);
        }

        /// <summary>The type of the value: the type argument of a task, otherwise the return type itself.</summary>
        private static ITypeSymbol? Result(ITypeSymbol returned)
        {
            if (returned is INamedTypeSymbol { Name: "Task" or "ValueTask", TypeArguments.Length: 1 } task
                && task.ContainingNamespace?.ToDisplayString() == "System.Threading.Tasks")
            {
                return task.TypeArguments[0];
            }

            return returned.SpecialType == SpecialType.System_Void ? null : returned;
        }

        private static string Corrected(ITypeSymbol returned)
        {
            var format = SymbolDisplayFormat.MinimallyQualifiedFormat;

            if (returned is INamedTypeSymbol { Name: "Task" or "ValueTask", TypeArguments.Length: 1 } task
                && task.ContainingNamespace?.ToDisplayString() == "System.Threading.Tasks")
            {
                return task.Name + "<" + task.TypeArguments[0].ToDisplayString(format) + "?>";
            }

            return returned.ToDisplayString(format) + "?";
        }

        private static bool IsGivenByAnotherAssembly(IMethodSymbol function, Compilation compilation)
        {
            ISymbol member = function.AssociatedSymbol ?? function;
            var bases = new List<ISymbol>();

            switch (member)
            {
                case IMethodSymbol method:
                    if (method.OverriddenMethod != null)
                    {
                        bases.Add(method.OverriddenMethod);
                    }

                    bases.AddRange(method.ExplicitInterfaceImplementations);
                    break;

                case IPropertySymbol property:
                    if (property.OverriddenProperty != null)
                    {
                        bases.Add(property.OverriddenProperty);
                    }

                    bases.AddRange(property.ExplicitInterfaceImplementations);
                    break;
            }

            var type = member.ContainingType;

            if (type != null)
            {
                bases.AddRange(type.AllInterfaces
                    .SelectMany(x => x.GetMembers(member.Name))
                    .Where(x => SymbolEqualityComparer.Default.Equals(type.FindImplementationForInterfaceMember(x), member)));
            }

            return bases.Any(x => !SymbolEqualityComparer.Default.Equals(x.OriginalDefinition.ContainingAssembly, compilation.Assembly));
        }
    }
}
