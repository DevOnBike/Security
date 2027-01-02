using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// HMD007 - a <c>SafeByteArray</c>, a <c>SafeByteSpan</c> or a <c>SecretAccess</c> is made and no <c>using</c>
    /// holds it.
    ///
    /// <para>The first two are structs, and a struct has no finalizer: the wipe is the call of <c>Dispose</c> and
    /// nothing else. Without <c>using</c> an exception between the allocation and the wipe leaves the key in memory,
    /// and a buffer that goes directly into a call (<c>Use(SafeByteArray.Create(32))</c>) is never wiped. A
    /// <c>SecretAccess</c> is an open read of a secret (<c>secret.Open()</c>): its <c>Dispose</c> ends the read, and
    /// without it the pages of the secret stay readable and the secret is never wiped.</para>
    ///
    /// <para>The rule reads each expression that makes such a value: <c>new SafeByteArray(...)</c>,
    /// <c>new SafeByteSpan(...)</c>, <c>SafeByteArray.Create(...)</c>, <c>Open()</c>, and a call, a property or an
    /// <c>await</c> that gives one of the three types. Correct shapes: the initializer of a <c>using</c> declaration, the resource of a <c>using</c>
    /// statement, and a method that gives the buffer to its caller (<c>return SafeByteArray.Create(n);</c>, or a
    /// local that the method returns as that type). The caller is then the place that the rule reads.</para>
    ///
    /// <para>Limits: a <c>try</c> with <c>Dispose</c> in its <c>finally</c> is reported; write <c>using</c>. A
    /// method that returns its buffer is not checked for a wipe on its own failure path, and a copy of the struct
    /// (<c>var other = key;</c>) is not seen.</para>
    /// </summary>
    [DiagnosticAnalyzer(LanguageNames.CSharp)]
    public sealed class SecretBufferWithoutUsingAnalyzer : DiagnosticAnalyzer
    {
        public const string DiagnosticId = "HMD007";

        private static readonly DiagnosticDescriptor Rule = new(
            DiagnosticId,
            title: "secret buffer without using",
            messageFormat:
                "{0} is not in a 'using', so no path is sure to {1}; write 'using var', or return it to a "
                + "caller that does",
            category: "Security",
            defaultSeverity: DiagnosticSeverity.Warning,
            isEnabledByDefault: true,
            description:
                "SafeByteArray and SafeByteSpan are structs without a finalizer: the wipe of the key is the call of "
                + "Dispose. SecretAccess is an open read of a secret, and its Dispose ends the read. Only a using "
                + "makes that call on every path.");

        public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } = [Rule];

        public override void Initialize(AnalysisContext context)
        {
            context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
            context.EnableConcurrentExecution();
            context.RegisterCompilationStartAction(OnCompilationStart);
        }

        private static void OnCompilationStart(CompilationStartAnalysisContext context)
        {
            var types = SecretTypes.From(context.Compilation);

            if (types.SafeByteArray == null && types.SafeByteSpan == null)
            {
                return;
            }

            context.RegisterOperationAction(
                x => Analyze(x, types),
                OperationKind.ObjectCreation,
                OperationKind.Invocation,
                OperationKind.Await,
                OperationKind.PropertyReference);
        }

        private static void Analyze(OperationAnalysisContext context, SecretTypes types)
        {
            var made = context.Operation;

            if (!types.IsScoped(made.Type))
            {
                return;
            }

            // using var key = small ? SafeByteArray.Create(16) : SafeByteArray.Create(32); the choice is the value
            var value = made;

            // using SafeByteArray key = new(array); the compiler puts a conversion around new(...)
            while (value.Parent is IParenthesizedOperation
                || (value.Parent is IConversionOperation { IsImplicit: true } conversion && types.IsScoped(conversion.Type))
                || (value.Parent is IConditionalOperation conditional && conditional.Condition != value)
                || value.Parent is ISwitchExpressionArmOperation
                || (value.Parent is ISwitchExpressionOperation choice && choice.Value != value))
            {
                value = value.Parent;
            }

            switch (value.Parent)
            {
                // the caller of this method holds the buffer, and the rule reads the caller
                case IReturnOperation { Kind: OperationKind.Return }:
                    return;

                case IUsingOperation statement when statement.Resources == value:
                    return;

                case IVariableInitializerOperation { Parent: IVariableDeclaratorOperation declarator }:
                    if (declarator.Symbol.IsUsing || IsReturned(declarator, context.ContainingSymbol))
                    {
                        return;
                    }

                    context.ReportDiagnostic(Diagnostic.Create(Rule, declarator.Syntax.GetLocation(), "'" + declarator.Symbol.Name + "'", End(made.Type, types)));
                    return;

                default:
                    context.ReportDiagnostic(Diagnostic.Create(Rule, made.Syntax.GetLocation(), "The new " + made.Type.Name, End(made.Type, types)));
                    return;
            }
        }

        private static string End(ITypeSymbol type, SecretTypes types)
        {
            return types.IsBuffer(type) ? "wipe it" : "end the read, and the secret stays open";
        }

        /// <summary>The method returns the local as the buffer type: <c>return subKey;</c> in a method that returns <c>SafeByteArray</c>.</summary>
        private static bool IsReturned(IVariableDeclaratorOperation declarator, ISymbol containing)
        {
            var local = declarator.Symbol;

            foreach (var returned in Operations.BodyOf(declarator).Descendants().OfType<IReturnOperation>())
            {
                if (returned.ReturnedValue != null
                    && Returned(returned.ReturnedValue).Any(x => SymbolEqualityComparer.Default.Equals(x, local))
                    && SymbolEqualityComparer.Default.Equals(Operations.FunctionOf(returned, containing), local.ContainingSymbol))
                {
                    return true;
                }
            }

            return false;
        }

        /// <summary>
        /// The locals that a <c>return</c> gives as they are: the local, or one in a branch of <c>?:</c> or in an
        /// arm of a <c>switch</c> expression. A conversion to <c>byte[]</c> is not this shape: then the array leaves
        /// without its wrapper.
        /// </summary>
        private static IEnumerable<ILocalSymbol> Returned(IOperation value)
        {
            while (value is IParenthesizedOperation parenthesized)
            {
                value = parenthesized.Operand;
            }

            switch (value)
            {
                case ILocalReferenceOperation reference:
                    return new[] { reference.Local };

                case IConditionalOperation { WhenFalse: not null } conditional:
                    return Returned(conditional.WhenTrue).Concat(Returned(conditional.WhenFalse));

                case ISwitchExpressionOperation choice:
                    return choice.Arms.SelectMany(x => Returned(x.Value));

                default:
                    return Enumerable.Empty<ILocalSymbol>();
            }
        }
    }
}
