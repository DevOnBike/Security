using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// HMD010 - a buffer that a <c>using</c> wipes, or an open read that a <c>using</c> ends, leaves its method.
    ///
    /// <para><c>using var key = SafeByteArray.Create(32);</c> wipes the array when the method ends. Whoever still
    /// holds that array then holds zeros, and a cipher takes a key of zeros without an error.
    /// <c>using var access = secret.Open();</c> ends the read when the method ends: the span is then over pages
    /// without access, and a read of it stops the process. The rule reports the ways out of the method:</para>
    ///
    /// <list type="bullet">
    /// <item><c>return key;</c>, <c>return key.Span;</c> and the same through a conversion: the caller gets zeros.</item>
    /// <item><c>_key = key;</c> for a field, for a property of this compilation, and for a <c>ref</c> or
    /// <c>out</c> parameter: the object keeps an array of zeros. The same for a local that is declared outside the
    /// scope of the <c>using</c> (<c>using (var access = ...) { outer = access.Span; }</c>).</item>
    /// <item><c>return WorkAsync(key);</c> in a method that is not <c>async</c>: the <c>using</c> wipes the buffer
    /// when the method returns the task, and the work can still run. Write <c>async</c> and <c>await</c>.</item>
    /// </list>
    ///
    /// <para>A buffer that the caller must get comes from <c>SecretBytes</c>, or from a method that returns the
    /// <c>SafeByteArray</c> itself and has no <c>using</c> for it (HMD007 then reads the caller).</para>
    ///
    /// <para>The rule follows the value through its span (<c>key.Span</c>), a part of the span (<c>Slice</c>, a
    /// range) and a local that got one of these, or a copy of the struct, in its declaration.</para>
    ///
    /// <para>Limits: a copy (<c>key.Span.ToArray()</c>) is another array and is not reported here. A lambda that
    /// captures the buffer, a task that is stored and not returned, an iterator, an object that got the buffer in
    /// its constructor, and a local that gets the value in a later assignment are not seen. A property of another
    /// library is not reported where it is no indexer, because some of them copy (<c>aes.Key = key</c>).</para>
    /// </summary>
    [DiagnosticAnalyzer(LanguageNames.CSharp)]
    public sealed class WipedBufferLeavesMethodAnalyzer : DiagnosticAnalyzer
    {
        public const string DiagnosticId = "HMD010";

        private const int MaxSteps = 8;

        private static readonly DiagnosticDescriptor Rule = new(
            DiagnosticId,
            title: "wiped buffer leaves its method",
            messageFormat: "The 'using' of '{0}' {2} when this method ends, and {1}",
            category: "Security",
            defaultSeverity: DiagnosticSeverity.Warning,
            isEnabledByDefault: true,
            description:
                "A SafeByteArray or SafeByteSpan in a using is zeros after its method, and the span of a SecretAccess "
                + "in a using is over closed pages. Neither must be returned, stored in a member, or given to a task "
                + "that the method returns without an await.");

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

            var tasks = new[]
                {
                    "System.Threading.Tasks.Task",
                    "System.Threading.Tasks.Task`1",
                    "System.Threading.Tasks.ValueTask",
                    "System.Threading.Tasks.ValueTask`1",
                }
                .Select(context.Compilation.GetTypeByMetadataName)
                .Where(x => x != null)
                .ToImmutableArray();

            context.RegisterOperationAction(x => AnalyzeReturn(x, types, tasks), OperationKind.Return);
            context.RegisterOperationAction(x => AnalyzeAssignment(x, types), OperationKind.SimpleAssignment, OperationKind.CoalesceAssignment);
        }

        private static void AnalyzeReturn(OperationAnalysisContext context, SecretTypes types, ImmutableArray<INamedTypeSymbol> tasks)
        {
            var returned = (IReturnOperation)context.Operation;

            if (returned.ReturnedValue == null)
            {
                return;
            }

            var function = Operations.FunctionOf(returned, context.ContainingSymbol);
            var buffer = UsingBuffer(returned.ReturnedValue, types, function);

            if (buffer != null)
            {
                Report(context, types, returned.ReturnedValue, buffer,
                    "the caller gets zeros; return an array of SecretBytes, or the SafeByteArray of a local that has no 'using'",
                    "the caller gets a span that must not be read; compute the result in this method");
                return;
            }

            if (function is IMethodSymbol { IsAsync: false }
                && Operations.Unwrap(returned.ReturnedValue) is IInvocationOperation call
                && tasks.Any(x => SymbolEqualityComparer.Default.Equals(call.Type?.OriginalDefinition, x)))
            {
                // WorkAsync(key).ContinueWith(...), Task.WhenAll(WorkAsync(key), ...): the buffer is an argument of a
                // call anywhere in the expression that makes the task
                var given = call.DescendantsAndSelf()
                    .OfType<IArgumentOperation>()
                    .Select(x => UsingBuffer(x.Value, types, function))
                    .FirstOrDefault(x => x != null);

                if (given != null)
                {
                    const string still = "the task that this method returns can still run then; make the method 'async' and 'await' the call";

                    Report(context, types, call, given, still, still);
                }
            }
        }

        private static void AnalyzeAssignment(OperationAnalysisContext context, SecretTypes types)
        {
            var assignment = (IAssignmentOperation)context.Operation;

            var outlives = assignment.Target switch
            {
                // an object that is a local of this method ends with the method unless other code stores it; the rule
                // does not follow it
                IMemberReferenceOperation { Instance: ILocalReferenceOperation } => false,
                IMemberReferenceOperation { Instance: IInstanceReferenceOperation { ReferenceKind: InstanceReferenceKind.ImplicitReceiver } } member
                    when IsMadeForALocal(member) => false,
                IFieldReferenceOperation => true,
                // an indexer stores what it gets; another property of another library can copy
                IPropertyReferenceOperation property => property.Property.IsIndexer
                    || SymbolEqualityComparer.Default.Equals(property.Property.ContainingAssembly, types.Own),
                IParameterReferenceOperation parameter => parameter.Parameter.RefKind is RefKind.Ref or RefKind.Out,
                IArrayElementReferenceOperation element => Operations.Unwrap(element.ArrayReference) is IMemberReferenceOperation,
                // decided below, when the buffer is known: a local outlives the buffer where its scope is wider
                ILocalReferenceOperation => true,
                _ => false
            };

            if (!outlives)
            {
                return;
            }

            var buffer = UsingBuffer(assignment.Value, types, Operations.FunctionOf(assignment, context.ContainingSymbol));

            if (buffer != null && assignment.Target is ILocalReferenceOperation local && !IsDeclaredOutsideTheScopeOf(local.Local, buffer))
            {
                return;
            }

            if (buffer != null)
            {
                Report(context, types, assignment.Value, buffer,
                    "'" + Name(assignment.Target) + "' then holds zeros; keep a key that lives longer in a ProtectedSecret",
                    "'" + Name(assignment.Target) + "' then holds a span that must not be read; keep the ProtectedSecret, not its open read");
            }
        }

        /// <summary>
        /// The local that <paramref name="value"/> is, when a <c>using</c> of <paramref name="function"/> holds it
        /// and it is a <c>SafeByteArray</c>, a <c>SafeByteSpan</c> or a <c>SecretAccess</c>: the local itself, a
        /// conversion of it, its span (<c>key.Span</c>, <c>key.ReadOnlySpan</c>, <c>key.Buffer</c>), a part of that
        /// span (<c>Slice</c>, a range), and a local that got one of these in its declaration. Another call on it
        /// (<c>ToArray()</c>) makes another value.
        /// </summary>
        private static ILocalSymbol UsingBuffer(IOperation value, SecretTypes types, ISymbol function)
        {
            // cond ? key : null, a switch expression, key ?? other, (key, 1): one of the choices is the buffer
            return Operations.Choices(value).Select(x => UsingBufferItself(x, types, function)).FirstOrDefault(x => x != null);
        }

        private static ILocalSymbol UsingBufferItself(IOperation value, SecretTypes types, ISymbol function, int steps = MaxSteps)
        {
            if (steps == 0 || value == null)
            {
                return null;
            }

            value = Operations.Unwrap(value);

            switch (value)
            {
                // key.Length is a number and not the buffer
                case IPropertyReferenceOperation { Instance: not null, Property.Name: "Span" or "ReadOnlySpan" or "Buffer" } property
                    when types.IsScoped(property.Property.ContainingType):
                    return UsingBufferItself(property.Instance, types, function, steps - 1);

                // a part of the span is a view of the same memory
                case IInvocationOperation { TargetMethod.Name: "Slice", Instance: not null } slice:
                    return UsingBufferItself(slice.Instance, types, function, steps - 1);

                case IImplicitIndexerReferenceOperation range:
                    return UsingBufferItself(range.Instance, types, function, steps - 1);

                case ILocalReferenceOperation { Local.IsUsing: true } reference
                    when types.IsScoped(reference.Local.Type)
                        && SymbolEqualityComparer.Default.Equals(reference.Local.ContainingSymbol, function):
                    return reference.Local;

                // var span = key.Span; var copy = access; - one step back per local, and no flow analysis
                case ILocalReferenceOperation { Local.IsUsing: false } alias:
                    return UsingBufferItself(Operations.InitializerOf(alias.Local, alias), types, function, steps - 1);

                default:
                    return null;
            }
        }

        /// <summary>
        /// The target is declared outside the scope of the <c>using</c> that holds <paramref name="buffer"/>, so it
        /// is still there when the <c>using</c> ends: the statement of <c>using (var x = ...) { }</c>, or the block
        /// around <c>using var x = ...;</c>.
        /// </summary>
        private static bool IsDeclaredOutsideTheScopeOf(ILocalSymbol target, ILocalSymbol buffer)
        {
            var made = buffer.DeclaringSyntaxReferences.FirstOrDefault()?.GetSyntax();
            var declared = target.DeclaringSyntaxReferences.FirstOrDefault()?.GetSyntax();

            if (made == null || declared == null)
            {
                return false;
            }

            SyntaxNode scope = made.FirstAncestorOrSelf<UsingStatementSyntax>(x => x.Declaration != null && x.Declaration.Span.Contains(made.Span));

            scope ??= made.FirstAncestorOrSelf<LocalDeclarationStatementSyntax>()?.Parent;

            return scope != null && !scope.Span.Contains(declared.Span);
        }

        /// <summary><c>var holder = new Holder { Key = key };</c>: the object that the initializer fills goes into a local.</summary>
        private static bool IsMadeForALocal(IOperation member)
        {
            for (var parent = member.Parent; parent != null; parent = parent.Parent)
            {
                if (parent is IObjectCreationOperation made)
                {
                    IOperation value = made;

                    while (value.Parent is IConversionOperation or IParenthesizedOperation)
                    {
                        value = value.Parent;
                    }

                    return value.Parent is IVariableInitializerOperation { Parent: IVariableDeclaratorOperation };
                }
            }

            return false;
        }

        private static string Name(IOperation target)
        {
            return target switch
            {
                IArrayElementReferenceOperation element when Operations.Unwrap(element.ArrayReference) is IMemberReferenceOperation array => array.Member.Name,
                IPropertyReferenceOperation { Property.IsIndexer: true, Instance: not null } indexer when Operations.Unwrap(indexer.Instance) is IMemberReferenceOperation owner => owner.Member.Name,
                IMemberReferenceOperation member => member.Member.Name,
                IParameterReferenceOperation parameter => parameter.Parameter.Name,
                ILocalReferenceOperation local => local.Local.Name,
                _ => "the target"
            };
        }

        private static void Report(OperationAnalysisContext context, SecretTypes types, IOperation at, ILocalSymbol buffer, string ofABuffer, string ofARead)
        {
            var read = SymbolEqualityComparer.Default.Equals(buffer.Type.OriginalDefinition, types.SecretAccess);

            context.ReportDiagnostic(Diagnostic.Create(
                Rule, at.Syntax.GetLocation(), buffer.Name, read ? ofARead : ofABuffer, read ? "ends the read" : "wipes the buffer"));
        }
    }
}
