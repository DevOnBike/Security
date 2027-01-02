using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// HMD002 - a thread that blocks on a task: <c>.Wait()</c>, <c>.Result</c>, <c>.GetAwaiter().GetResult()</c>,
    /// <c>Task.WaitAll</c> or <c>Task.WaitAny</c>.
    ///
    /// <para>A blocked thread holds itself while the continuation of the task can need a thread to finish. Under a
    /// saturated thread pool, or on a context with one thread, the caller of the library hangs with no exception.
    /// A library cannot know the context of its caller, so it offers a synchronous path that is synchronous all the
    /// way (as <c>AbstractTimestampClient</c> does with <c>HttpClient.Send</c>) and never wraps the asynchronous
    /// one.</para>
    ///
    /// <para>The rule reads the SYMBOL that the call binds to, not the text of the call. So it also finds
    /// <c>task.ConfigureAwait(false).GetAwaiter().GetResult()</c>, an awaiter that was stored in a variable,
    /// <c>task?.Wait()</c> and <c>task?.Result</c>; and it leaves <c>SemaphoreSlim.Wait()</c> and a
    /// <c>Result</c> property of another type alone.</para>
    ///
    /// <para>A legitimate use (a task that is known to be complete, a <c>Dispose</c> that cannot be asynchronous)
    /// takes <c>#pragma warning disable HMD002</c> with the reason.</para>
    /// </summary>
    [DiagnosticAnalyzer(LanguageNames.CSharp)]
    public sealed class SyncOverAsyncAnalyzer : DiagnosticAnalyzer
    {
        public const string DiagnosticId = "HMD002";

        private static readonly DiagnosticDescriptor Rule = new(
            DiagnosticId,
            title: "blocking on a task",
            messageFormat:
                "'{0}' blocks a thread on a task - under a saturated thread pool, or on a single-threaded "
                + "context, the waiter and the continuation of the task deadlock and the caller hangs with no "
                + "exception; await it, or state why blocking is safe here with a pragma",
            category: "Reliability",
            defaultSeverity: DiagnosticSeverity.Warning,
            isEnabledByDefault: true,
            description:
                "Blocking on a task holds a thread until the task completes, while the task may need a "
                + "thread to complete. The result is a hang with no exception. Blocking synchronisation "
                + "primitives (SemaphoreSlim.Wait and similar) are not reported: they are not tasks and "
                + "have no continuation to starve.");

        public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } = [Rule];

        public override void Initialize(AnalysisContext context)
        {
            context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
            context.EnableConcurrentExecution();
            context.RegisterCompilationStartAction(OnCompilationStart);
        }

        private static void OnCompilationStart(CompilationStartAnalysisContext context)
        {
            var known = new BlockingTypes(context.Compilation);

            // no Task in the compilation: there is nothing to block on
            if (known.Task == null)
            {
                return;
            }

            context.RegisterOperationAction(x => AnalyzeInvocation(x, known), OperationKind.Invocation);
            context.RegisterOperationAction(x => AnalyzeProperty(x, known), OperationKind.PropertyReference);
        }

        /// <summary>Finds <c>Wait</c>, <c>WaitAll</c> and <c>WaitAny</c> of <c>Task</c>, and <c>GetResult</c> of an awaiter.</summary>
        private static void AnalyzeInvocation(OperationAnalysisContext context, BlockingTypes known)
        {
            var invocation = (IInvocationOperation)context.Operation;
            var method = invocation.TargetMethod;
            var owner = method.ContainingType?.OriginalDefinition;

            if (owner == null)
            {
                return;
            }

            // The owner decides. SemaphoreSlim.Wait() and CountdownEvent.Wait() are the reason this rule
            // checks the type that declares the method, and not the name of the method alone.
            switch (method.Name)
            {
                case "Wait" when BlockingTypes.Same(owner, known.Task):
                    Report(context, "Wait()");
                    break;

                case "WaitAll" when BlockingTypes.Same(owner, known.Task):
                    Report(context, "Task.WaitAll()");
                    break;

                case "WaitAny" when BlockingTypes.Same(owner, known.Task):
                    Report(context, "Task.WaitAny()");
                    break;

                case "GetResult" when known.IsAwaiter(owner):
                    Report(context, "GetAwaiter().GetResult()");
                    break;
            }
        }

        /// <summary>Finds a read of <c>Task&lt;T&gt;.Result</c> and <c>ValueTask&lt;T&gt;.Result</c>.</summary>
        private static void AnalyzeProperty(OperationAnalysisContext context, BlockingTypes known)
        {
            var reference = (IPropertyReferenceOperation)context.Operation;

            if (reference.Property.Name != "Result")
            {
                return;
            }

            var owner = reference.Property.ContainingType?.OriginalDefinition;

            if (!BlockingTypes.Same(owner, known.TaskOfResult) && !BlockingTypes.Same(owner, known.ValueTaskOfResult))
            {
                return;
            }

            // nameof(task.Result) reads the name and never the value
            for (var parent = reference.Parent; parent != null; parent = parent.Parent)
            {
                if (parent is INameOfOperation)
                {
                    return;
                }
            }

            Report(context, "Result");
        }

        private static void Report(OperationAnalysisContext context, string what)
        {
            context.ReportDiagnostic(Diagnostic.Create(Rule, context.Operation.Syntax.GetLocation(), what));
        }
    }
}
