using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// HMD009 - a secret goes into a new ordinary <c>byte[]</c>, and the place it goes to says that it is a secret.
    ///
    /// <para>HMD006 knows a secret by the name of the value. This rule knows it by the destination, whatever the
    /// name is: the array that <c>new SafeByteArray(array)</c> or <c>new SafeByteSpan(array)</c> wraps, the array
    /// that <c>ISecret.WriteSecretIntoBuffer</c> writes into, and the array of the extension <c>Fill</c> for an
    /// <c>ISecret</c>. The wipe of such a wrapper is reliable only for an array that never moves; the garbage
    /// collector moves an ordinary array and leaves the earlier bytes behind. Take the array from
    /// <c>SafeByteArray.Create</c> or <c>SecretBytes</c>.</para>
    ///
    /// <para>The rule reports the argument when it is a new ordinary array (the list of <see cref="OrdinaryByteArray"/>),
    /// also inside <c>new ArraySegment&lt;byte&gt;(...)</c>, <c>new Span&lt;byte&gt;(...)</c> and <c>AsSpan()</c>, and
    /// when it is a local that got such an array in its declaration.</para>
    ///
    /// <para>Limits: a local is read at its declaration only, one step back; a parameter, a field and an array that
    /// a method of this compilation made are not followed.</para>
    /// </summary>
    [DiagnosticAnalyzer(LanguageNames.CSharp)]
    public sealed class SecretDestinationAnalyzer : DiagnosticAnalyzer
    {
        public const string DiagnosticId = "HMD009";

        private static readonly DiagnosticDescriptor Rule = new(
            DiagnosticId,
            title: "secret into an array that can move",
            messageFormat:
                "'{0}' takes a secret, and '{1}' made its array where the garbage collector can move it, so a wipe "
                + "can leave a copy behind; take the array from SafeByteArray.Create or SecretBytes",
            category: "Security",
            defaultSeverity: DiagnosticSeverity.Warning,
            isEnabledByDefault: true,
            description:
                "The array behind a SafeByteArray or a SafeByteSpan, and the array that an ISecret writes itself "
                + "into, hold key material. They must be arrays that the garbage collector never moves.");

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

            if (types.SafeByteArray == null && types.SafeByteSpan == null && types.Secret == null)
            {
                return;
            }

            context.RegisterOperationAction(x => AnalyzeCreation(x, types), OperationKind.ObjectCreation);
            context.RegisterOperationAction(x => AnalyzeCall(x, types), OperationKind.Invocation);
        }

        private static void AnalyzeCreation(OperationAnalysisContext context, SecretTypes types)
        {
            var creation = (IObjectCreationOperation)context.Operation;

            if (types.IsBuffer(creation.Type) && creation.Arguments.Length == 1)
            {
                Check(context, types, creation.Arguments[0], "new " + creation.Type.Name + "()");
            }
        }

        private static void AnalyzeCall(OperationAnalysisContext context, SecretTypes types)
        {
            var call = (IInvocationOperation)context.Operation;
            var method = call.TargetMethod;

            // ISecret.WriteSecretIntoBuffer(ArraySegment<byte>), through the interface or through a class
            if (method.Name == "WriteSecretIntoBuffer" && method.Parameters.Length == 1 && types.IsSecret(method.ContainingType))
            {
                Check(context, types, call.Arguments[0], "WriteSecretIntoBuffer()");
                return;
            }

            // secret.Fill(bytes): the extension of this library for an ISecret
            var declared = method.ReducedFrom ?? method;

            if (declared.Name == "Fill"
                && declared.IsExtensionMethod
                && declared.Parameters.Length == 2
                && types.IsSecret(declared.Parameters[0].Type)
                && OrdinaryByteArray.IsByteArray(declared.Parameters[1].Type))
            {
                var bytes = call.Arguments.FirstOrDefault(x => OrdinaryByteArray.IsByteArray(x.Parameter?.Type));

                if (bytes != null)
                {
                    Check(context, types, bytes, "Fill()");
                }
            }
        }

        private static void Check(OperationAnalysisContext context, SecretTypes types, IArgumentOperation argument, string destination)
        {
            var value = Array(argument.Value);
            var source = OrdinaryByteArray.Find(value, types.Own, types.Collector);

            if (source == null && Operations.Unwrap(value) is ILocalReferenceOperation local)
            {
                var first = Operations.InitializerOf(local.Local, local);

                source = first == null ? null : OrdinaryByteArray.Find(Array(first), types.Own, types.Collector);
            }

            if (source != null)
            {
                context.ReportDiagnostic(Diagnostic.Create(Rule, argument.Syntax.GetLocation(), destination, OrdinaryByteArray.Describe(source)));
            }
        }

        /// <summary>
        /// The array under the wrappers that only point at it: <c>new ArraySegment&lt;byte&gt;(array)</c>,
        /// <c>new Span&lt;byte&gt;(array)</c>, <c>array.AsSpan()</c>.
        /// </summary>
        private static IOperation Array(IOperation value)
        {
            while (true)
            {
                value = Operations.Unwrap(value);

                switch (value)
                {
                    case IObjectCreationOperation { Arguments.Length: > 0 } wrapper when IsView(wrapper.Type):
                        value = First(wrapper.Arguments).Value;
                        break;

                    case IInvocationOperation { TargetMethod.Name: "AsSpan" or "AsMemory", Arguments.Length: > 0 } view
                        when view.TargetMethod.ContainingType?.Name == "MemoryExtensions":
                        value = First(view.Arguments).Value;
                        break;

                    default:
                        return value;
                }
            }
        }

        /// <summary>The argument of the first parameter, wherever a named argument puts it in the call.</summary>
        private static IArgumentOperation First(System.Collections.Immutable.ImmutableArray<IArgumentOperation> arguments)
        {
            return arguments.FirstOrDefault(x => x.Parameter?.Ordinal == 0) ?? arguments[0];
        }

        private static bool IsView(ITypeSymbol type)
        {
            return type is INamedTypeSymbol { Name: "ArraySegment" or "Span" or "ReadOnlySpan" or "Memory" or "ReadOnlyMemory", ContainingNamespace.Name: "System" };
        }
    }
}
