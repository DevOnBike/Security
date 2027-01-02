using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// HMD020 - an object in a <c>using</c> is still in use after its method.
    ///
    /// <para>The <c>using</c> disposes the object when the method ends. Whoever gets it then has an object that throws
    /// <c>ObjectDisposedException</c>, or one that answers with what is left. The rule reports:</para>
    ///
    /// <list type="bullet">
    /// <item><c>return stream;</c> for the local of a <c>using</c>, and <c>return new StreamReader(stream);</c>, an object that
    /// needs it and has a <c>Dispose</c> of its own;</item>
    /// <item><c>_stream = stream;</c> for a field, a property of this compilation, an indexer, a <c>ref</c> or <c>out</c>
    /// parameter, and a local that is declared outside the scope of the <c>using</c>;</item>
    /// <item><c>return client.SendAsync(message);</c> in a method that is not <c>async</c>: the method returns the task and
    /// disposes the object while the work runs. Write <c>async</c> and <c>await</c>.</item>
    /// </list>
    ///
    /// <para>HMD010 is the same rule for the buffers and the open reads of <c>Primitives/</c>, where the result is a key of
    /// zeros and no exception.</para>
    ///
    /// <para>Limits: a <c>using (existing)</c> over a local of another statement, an alias of the local, a task that is
    /// stored and not returned, and an iterator are not seen.</para>
    /// </summary>
    [DiagnosticAnalyzer(LanguageNames.CSharp)]
    public sealed class DisposedValueLeavesMethodAnalyzer : DiagnosticAnalyzer
    {
        public const string DiagnosticId = "HMD020";

        private static readonly DiagnosticDescriptor Rule = new(
            DiagnosticId,
            title: "disposed object leaves its method",
            messageFormat: "The 'using' of '{0}' disposes it when this method ends, and {1}",
            category: "Reliability",
            defaultSeverity: DiagnosticSeverity.Warning,
            isEnabledByDefault: true,
            description:
                "An object in a using is disposed after its method. It must not be returned, stored in a member, or given to a "
                + "task that the method returns without an await.");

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

            context.RegisterOperationAction(x => AnalyzeReturn(x, disposables), OperationKind.Return);
            context.RegisterOperationAction(x => AnalyzeAssignment(x, disposables), OperationKind.SimpleAssignment, OperationKind.CoalesceAssignment);
        }

        private static void AnalyzeReturn(OperationAnalysisContext context, Disposables disposables)
        {
            var returned = (IReturnOperation)context.Operation;

            if (returned.ReturnedValue == null)
            {
                return;
            }

            var function = Operations.FunctionOf(returned, context.ContainingSymbol);

            if (HeldIn(returned.ReturnedValue, disposables, function) is { } held)
            {
                Report(context, returned.ReturnedValue, held, "the caller gets it disposed; take the 'using' away, so that the caller disposes it");
            }
            else if (function is IMethodSymbol { IsAsync: false } && HeldByATask(returned.ReturnedValue, disposables, function) is { } used)
            {
                Report(context, returned.ReturnedValue, used, "the task that this method returns can still run then; make the method 'async' and 'await' the call");
            }
        }

        private static void AnalyzeAssignment(OperationAnalysisContext context, Disposables disposables)
        {
            var assignment = (IAssignmentOperation)context.Operation;

            if (!LeavingValues.CanOutlive(assignment.Target, disposables.Own)
                || HeldIn(assignment.Value, disposables, Operations.FunctionOf(assignment, context.ContainingSymbol)) is not { } held)
            {
                return;
            }

            if (assignment.Target is ILocalReferenceOperation local && !LeavingValues.IsDeclaredOutsideTheScopeOf(local.Local, held))
            {
                return;
            }

            Report(context, assignment.Value, held, "'" + LeavingValues.Name(assignment.Target) + "' then holds a disposed object; the owner of '" + LeavingValues.Name(assignment.Target) + "' disposes it, not a 'using'");
        }

        /// <summary>
        /// The local of a <c>using</c> of <paramref name="function"/> that <paramref name="value"/> is, that a finished task
        /// carries, or that a new disposable object gets in its constructor: a reader over a stream reads the stream later.
        /// </summary>
        private static ILocalSymbol HeldIn(IOperation value, Disposables disposables, ISymbol function)
        {
            foreach (var choice in Operations.Choices(value))
            {
                if (HeldItself(choice, disposables, function) is { } held)
                {
                    return held;
                }

                // Task.FromResult(key): the task is a package around the object
                if (choice is IInvocationOperation { TargetMethod.Name: "FromResult", Arguments.Length: 1 } package
                    && disposables.IsTask(package.TargetMethod.ContainingType)
                    && HeldIn(package.Arguments[0].Value, disposables, function) is { } packed)
                {
                    return packed;
                }

                if (choice is IObjectCreationOperation made && disposables.Is(made.Type))
                {
                    var given = made.Arguments.Select(x => HeldIn(x.Value, disposables, function)).FirstOrDefault(x => x != null);

                    if (given != null)
                    {
                        return given;
                    }
                }
            }

            return null;
        }

        private static ILocalSymbol HeldItself(IOperation value, Disposables disposables, ISymbol function)
        {
            return value is ILocalReferenceOperation { Local.IsUsing: true } reference
                && disposables.Is(reference.Local.Type)
                && SymbolEqualityComparer.Default.Equals(reference.Local.ContainingSymbol, function)
                    ? reference.Local
                    : null;
        }

        /// <summary>
        /// A call that gives a task and works with the object: as its receiver, as an argument, or in a lambda that it gets.
        /// A call that gives no task ends before the method does (<c>Task.FromResult(key.Sign(data))</c>).
        /// </summary>
        private static ILocalSymbol HeldByATask(IOperation value, Disposables disposables, ISymbol function)
        {
            foreach (var call in value.DescendantsAndSelf().OfType<IInvocationOperation>())
            {
                if (!disposables.IsTask(call.Type))
                {
                    continue;
                }

                var parts = call.Arguments.Select(x => Operations.Unwrap(x.Value));

                if (call.Instance != null)
                {
                    parts = parts.Concat([Operations.Unwrap(call.Instance)]);
                }

                foreach (var part in parts)
                {
                    var used = part is IDelegateCreationOperation or IAnonymousFunctionOperation ? part.Descendants() : [part];

                    if (used.Select(x => HeldItself(x, disposables, function)).FirstOrDefault(x => x != null) is { } held)
                    {
                        return held;
                    }
                }
            }

            return null;
        }

        private static void Report(OperationAnalysisContext context, IOperation at, ILocalSymbol held, string then)
        {
            context.ReportDiagnostic(Diagnostic.Create(Rule, at.Syntax.GetLocation(), held.Name, then));
        }
    }
}
