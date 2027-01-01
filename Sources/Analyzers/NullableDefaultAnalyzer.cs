using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// HMD005 - <c>condition ? value : default</c> goes into a nullable type, and <c>default</c> is not <c>null</c> there.
    ///
    /// <para>In <c>DateTimeOffset? time = isKnown ? stamp : default;</c> the compiler first gives the whole expression
    /// the type <c>DateTimeOffset</c>. So <c>default</c> is the year 1 (or <c>0</c>, or <c>Guid.Empty</c>), and
    /// <c>HasValue</c> is true. A verification time or a limit that is "not set" is then a real value. Write
    /// <c>null</c> for no value, or the value itself when that is the meaning.</para>
    /// </summary>
    [DiagnosticAnalyzer(LanguageNames.CSharp)]
    public sealed class NullableDefaultAnalyzer : DiagnosticAnalyzer
    {
        public const string DiagnosticId = "HMD005";

        private static readonly DiagnosticDescriptor Rule = new(
            DiagnosticId,
            title: "default is not null here",
            messageFormat: "'default' is default({0}) here and not null, so the {0}? always has a value; write 'null', or the value that you mean",
            category: "Reliability",
            defaultSeverity: DiagnosticSeverity.Warning,
            isEnabledByDefault: true,
            description:
                "The compiler gives a conditional expression the type of its other branch before it converts it to "
                + "the nullable type. The literal default is then the zero value of that type.");

        public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } = [Rule];

        public override void Initialize(AnalysisContext context)
        {
            context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
            context.EnableConcurrentExecution();
            context.RegisterOperationAction(Analyze, OperationKind.Conversion);
        }

        private static void Analyze(OperationAnalysisContext context)
        {
            var conversion = (IConversionOperation)context.Operation;

            if (conversion.Type?.OriginalDefinition.SpecialType != SpecialType.System_Nullable_T
                || conversion.Operand.Type is not { IsValueType: true } type
                || type.OriginalDefinition.SpecialType == SpecialType.System_Nullable_T)
            {
                return;
            }

            var branches = conversion.Operand switch
            {
                IConditionalOperation conditional => [conditional.WhenTrue, conditional.WhenFalse],
                ISwitchExpressionOperation expression => expression.Arms.Select(x => x.Value).ToArray(),
                _ => []
            };

            // `default(Guid)` names its type, so its author knows the value: only the bare literal is reported
            foreach (var branch in branches.Where(x => x != null && x.Syntax.IsKind(SyntaxKind.DefaultLiteralExpression)))
            {
                context.ReportDiagnostic(Diagnostic.Create(
                    Rule,
                    branch.Syntax.GetLocation(),
                    type.ToDisplayString(SymbolDisplayFormat.MinimallyQualifiedFormat)));
            }
        }
    }
}
