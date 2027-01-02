using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// HMD011 - code that reads an open secret makes a copy of it that nobody wipes.
    ///
    /// <para><c>ProtectedSecret.Expose</c> and <c>SealedSecret.Expose</c> open the secret for the time of one
    /// call, and <c>Open()</c> opens it until the <c>Dispose</c> of the <c>SecretAccess</c>. Code that takes
    /// <c>secret.ToArray()</c> there moves the key into an ordinary array: the garbage collector moves it, no code
    /// wipes it, and every dump holds it. Code that makes text of the key makes a <c>string</c>, which no code can
    /// wipe at all: the rule reports every method of the platform or of another library that takes the span and
    /// returns a <c>string</c> (<c>Convert.ToBase64String</c>, <c>Convert.ToHexString</c>,
    /// <c>Encoding.GetString</c>, <c>Base64Url.EncodeToString</c>, <c>PemEncoding.WriteString</c> and the like). Compute the result from the span, or copy the secret into a
    /// buffer of <c>SafeByteArray.Create</c> (<c>secret.CopyTo(buffer)</c>; in a reader the state argument carries
    /// that buffer).</para>
    ///
    /// <para>The rule reads a reader that is a lambda or an anonymous method, and every use of the <c>Span</c> of a
    /// <c>SecretAccess</c>. It follows the span through <c>Slice</c>, a range (<c>secret[..16]</c>) and a local that
    /// got the span in its declaration.</para>
    ///
    /// <para>Limits: a reader that is a method group or a delegate in a variable is not read, and neither is a copy
    /// by other means (<c>CopyTo</c> into an ordinary array, a collection expression, a loop).
    /// <c>BitConverter.ToString</c> takes an array, so the copy that is reported there is the <c>ToArray()</c>
    /// before it. A method of this compilation that returns a <c>string</c> is not reported: the rule does not
    /// read its body. A result that is computed from the secret (a tag, a derived key) is not a copy and is not
    /// reported; HMD006 reads its name.</para>
    /// </summary>
    [DiagnosticAnalyzer(LanguageNames.CSharp)]
    public sealed class SecretCopyInReaderAnalyzer : DiagnosticAnalyzer
    {
        public const string DiagnosticId = "HMD011";

        private const int MaxSteps = 8;

        private static readonly DiagnosticDescriptor Rule = new(
            DiagnosticId,
            title: "copy of an exposed secret",
            messageFormat:
                "{1} copies the secret with '{0}', and no code wipes that copy; compute the result {2}, or copy "
                + "into a buffer of SafeByteArray.Create{3}",
            category: "Security",
            defaultSeverity: DiagnosticSeverity.Warning,
            isEnabledByDefault: true,
            description:
                "Expose opens a protected secret for one call, and Open opens it until the Dispose of the read. An "
                + "ordinary array or a string with the bytes of the secret outlives both in memory that is not wiped.");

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

            if (types.ProtectedSecret == null && types.SealedSecret == null)
            {
                return;
            }

            context.RegisterOperationAction(x => Analyze(x, types), OperationKind.Invocation);
        }

        private static void Analyze(OperationAnalysisContext context, SecretTypes types)
        {
            var expose = (IInvocationOperation)context.Operation;

            // access.Span.ToArray(): a copy of the span of an open read, wherever the code is
            if (Copy(expose, null, types) is { } copyOfARead)
            {
                context.ReportDiagnostic(Diagnostic.Create(
                    Rule, expose.Syntax.GetLocation(), copyOfARead, "This code", "from the span of the open read", ""));

                return;
            }

            if (expose.TargetMethod.Name != "Expose" || !types.IsHeldSecret(expose.TargetMethod.ContainingType))
            {
                return;
            }

            var reader = expose.Arguments.FirstOrDefault(x => x.Parameter?.Name == "reader")?.Value;

            if (reader == null
                || Operations.Unwrap(reader) is not IDelegateCreationOperation { Target: IAnonymousFunctionOperation function }
                || function.Symbol.Parameters.Length == 0)
            {
                return;
            }

            var secret = function.Symbol.Parameters[0];

            foreach (var call in function.Body.Descendants().OfType<IInvocationOperation>())
            {
                if (Copy(call, secret, types) is { } copy)
                {
                    context.ReportDiagnostic(Diagnostic.Create(
                        Rule, call.Syntax.GetLocation(), copy, "The reader of Expose", "inside the reader", " that the state argument carries"));
                }
            }
        }

        /// <summary>
        /// The name of the copy that <paramref name="call"/> makes of the secret, or <c>null</c>. The secret is the
        /// parameter of a reader, or with no parameter the <c>Span</c> of a <c>SecretAccess</c>.
        /// </summary>
        private static string Copy(IInvocationOperation call, IParameterSymbol secret, SecretTypes types)
        {
            var method = call.TargetMethod;

            if (method.Name == "ToArray" && call.Instance != null && IsTheSecret(call.Instance, secret, types, MaxSteps))
            {
                return "ToArray()";
            }

            // an extension method in its static form has the span as its first argument
            if (method.Name == "ToArray" && call.Instance == null && call.Arguments.Length == 1
                && IsTheSecret(call.Arguments[0].Value, secret, types, MaxSteps))
            {
                return "ToArray()";
            }

            if (MakesText(method, types) && call.Arguments.Any(x => IsTheSecret(x.Value, secret, types, MaxSteps)))
            {
                return method.ContainingType.Name + "." + method.Name + "()";
            }

            return null;
        }

        /// <summary>
        /// A method of the platform or of another library that returns a <c>string</c>. With the span of the secret
        /// among its arguments, that string is text of the secret: Base64, hexadecimal, PEM, or the characters
        /// themselves.
        /// </summary>
        private static bool MakesText(IMethodSymbol method, SecretTypes types)
        {
            return method.ReturnType.SpecialType == SpecialType.System_String
                && method.ContainingAssembly != null
                && !SymbolEqualityComparer.Default.Equals(method.ContainingAssembly, types.Own);
        }

        /// <summary>
        /// The value is the span of the secret, a part of it, or a local that got one of these in its declaration.
        /// With a <paramref name="secret"/> the span is that parameter of a reader; without one it is the
        /// <c>Span</c> of a <c>SecretAccess</c>.
        /// </summary>
        private static bool IsTheSecret(IOperation value, IParameterSymbol secret, SecretTypes types, int steps)
        {
            if (steps == 0)
            {
                return false;
            }

            value = Operations.Unwrap(value);

            switch (value)
            {
                case IParameterReferenceOperation parameter:
                    return secret != null && SymbolEqualityComparer.Default.Equals(parameter.Parameter, secret);

                case IPropertyReferenceOperation { Property.Name: "Span" } span:
                    return secret == null
                        && types.SecretAccess != null
                        && SymbolEqualityComparer.Default.Equals(span.Property.ContainingType, types.SecretAccess);

                case IInvocationOperation { TargetMethod.Name: "Slice", Instance: not null } slice:
                    return IsTheSecret(slice.Instance, secret, types, steps - 1);

                // secret[..16]
                case IImplicitIndexerReferenceOperation range:
                    return IsTheSecret(range.Instance, secret, types, steps - 1);

                case ILocalReferenceOperation local:
                    var first = Operations.InitializerOf(local.Local, local);

                    return first != null && IsTheSecret(first, secret, types, steps - 1);

                default:
                    return false;
            }
        }
    }
}
