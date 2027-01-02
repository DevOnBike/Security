using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// HMD019 - code makes an object with <c>Dispose</c>, and on some path nobody calls it.
    ///
    /// <para>In this library such an object is a key in the memory of the platform, a hash that has read a secret, a
    /// certificate, a stream or an answer of a server. A finalizer releases it at a time that nobody chooses, or there is
    /// none. The rule reads each <c>new</c> and each call that gives a disposable type, and follows the object to its
    /// owner. It reports:</para>
    ///
    /// <list type="bullet">
    /// <item>an object that nothing holds: <c>SHA256.Create().ComputeHash(data)</c>, <c>new Timer(...);</c>, and one that
    /// goes into a method that gives no disposable object back (<c>Send(new MemoryStream())</c>);</item>
    /// <item>a local without <c>using</c> that nothing disposes, or that a statement disposes only when no exception
    /// comes before it;</item>
    /// <item>a local that the method gives away (<c>return rsa;</c>, <c>_key = rsa;</c>, <c>new Holder(rsa)</c>) after a call
    /// that can throw, with no <c>catch</c> that disposes it;</item>
    /// <item>a property that makes a new object at each read, and a method that returns the object as a type without
    /// <c>Dispose</c>: the caller does not see that it has to release something.</item>
    /// </list>
    ///
    /// <para>Correct shapes: <c>using</c>; <c>Dispose</c> in a <c>finally</c>; a <c>catch</c> that disposes and throws again
    /// around the work, and then the <c>return</c>.</para>
    ///
    /// <para>Limits. The rule reads the order of the text and not each path: a local that one branch returns counts as
    /// given away. A constructor that takes the object counts as its new owner, and a lambda that uses it ends the search.
    /// A property of the platform that gives a new object at each read is not seen, and a method that gives the same
    /// object to each caller is reported: write a pragma with the reason.</para>
    /// </summary>
    [DiagnosticAnalyzer(LanguageNames.CSharp)]
    public sealed class DisposableWithoutOwnerAnalyzer : DiagnosticAnalyzer
    {
        public const string DiagnosticId = "HMD019";

        private static readonly ImmutableHashSet<string> Stores = ImmutableHashSet.Create(
            "Add", "TryAdd", "AddFirst", "AddLast", "Insert", "Push", "Enqueue", "TryWrite", "WriteAsync", "SetResult", "TrySetResult");

        private static readonly DiagnosticDescriptor Rule = new(
            DiagnosticId,
            title: "disposable without an owner",
            messageFormat: "{0}",
            category: "Reliability",
            defaultSeverity: DiagnosticSeverity.Warning,
            isEnabledByDefault: true,
            description:
                "An object with Dispose has one owner on each path: a using, a finally, or the code that the method gives it to. "
                + "Without one a key, a hash, a certificate or a connection stays until the garbage collector runs.");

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

            context.RegisterOperationAction(
                x => Analyze(x, disposables),
                OperationKind.ObjectCreation,
                OperationKind.Invocation,
                OperationKind.Await);
        }

        private static void Analyze(OperationAnalysisContext context, Disposables disposables)
        {
            var made = context.Operation;

            if (disposables.IsMade(made) && Problem(made, disposables, context.ContainingSymbol) is { } problem)
            {
                context.ReportDiagnostic(Diagnostic.Create(Rule, made.Syntax.GetLocation(), problem));
            }
        }

        private static string Problem(IOperation made, Disposables disposables, ISymbol containing)
        {
            var value = Whole(made);
            var name = made.Type.Name;

            switch (value.Parent)
            {
                case IReturnOperation { Kind: OperationKind.Return }:
                    var function = Operations.FunctionOf(value, containing);

                    if (function is IMethodSymbol { MethodKind: MethodKind.PropertyGet })
                    {
                        return $"The property makes a new '{name}' at each read, and its reader does not know that it has to dispose it; write a method";
                    }

                    return disposables.Is(value.Type) || disposables.IsTask(value.Type) || value.Type is null or IErrorTypeSymbol
                        ? null
                        : $"The new '{name}' leaves as '{value.Type.Name}', which has no 'Dispose', so the caller cannot release it";

                case IVariableInitializerOperation { Parent: IVariableDeclaratorOperation declarator }:
                    return declarator.Symbol.IsUsing ? null : ProblemOf(declarator.Symbol, made, disposables, containing);

                case ISimpleAssignmentOperation { Target: ILocalReferenceOperation local } assignment when assignment.Value == value:
                    return ProblemOf(local.Local, made, disposables, containing);

                case ISimpleAssignmentOperation { Target: IDiscardOperation }:
                case IExpressionStatementOperation when !GivesItsReceiver(made):
                    return Unowned(name, "nothing holds it");

                // if (Key(options) is { } key) { using (key) { ... } }
                case IIsPatternOperation { Pattern: IRecursivePatternOperation { DeclaredSymbol: ILocalSymbol matched } }:
                    return ProblemOf(matched, made, disposables, containing);

                case IIsPatternOperation { Pattern: IDeclarationPatternOperation { DeclaredSymbol: ILocalSymbol declared } }:
                    return ProblemOf(declared, made, disposables, containing);

                case IIsPatternOperation:
                case IBinaryOperation:
                    return Unowned(name, "the comparison does not keep it");

                case IArgumentOperation argument:
                    return GivesAway(argument, disposables)
                        ? null
                        : Unowned(name, $"'{((IInvocationOperation)argument.Parent).TargetMethod.Name}' gets it and is not its owner");

                // SHA256.Create().ComputeHash(data); a call that gives a disposable object can hold the first one
                case IInvocationOperation call when call.Instance == value:
                    return Disposables.IsRelease(call) || disposables.Is(call.Type) ? null : Unowned(name, $"only '{call.TargetMethod.Name}' uses it");

                case IPropertyReferenceOperation property when property.Instance == value:
                    return Unowned(name, $"only '{property.Property.Name}' uses it");

                case IConditionalAccessOperation access when access.Operation == value && !Disposables.IsRelease(access.WhenNotNull) && !disposables.Is(access.Type):
                    return Unowned(name, "only one expression uses it");

                default:
                    return null;
            }
        }

        private static string Unowned(string type, string why)
        {
            return $"Nobody disposes the new '{type}': {why}; put it in a 'using'";
        }

        private static string ProblemOf(ILocalSymbol local, IOperation made, Disposables disposables, ISymbol containing)
        {
            var function = Operations.FunctionOf(made, containing);
            var body = Operations.BodyOf(made);

            var uses = body.Descendants()
                .OfType<ILocalReferenceOperation>()
                .Where(x => SymbolEqualityComparer.Default.Equals(x.Local, local))
                .Select(x => (Reference: (IOperation)x, Use: UseOf(x, disposables, function, containing)))
                .ToList();

            if (uses.Any(x => x.Use is DisposableUse.Holds or DisposableUse.IsInAnotherFunction))
            {
                return null;
            }

            var released = uses.Where(x => x.Use == DisposableUse.Releases).Select(x => x.Reference).ToList();

            if (released.Any(IsInFinally))
            {
                return null;
            }

            var given = uses.Where(x => x.Use == DisposableUse.GivesAway && Starts(x.Reference) > Starts(made)).Select(x => x.Reference).OrderBy(Starts).FirstOrDefault();
            var guards = released.Select(GuardOf).Where(x => x != null).ToList();

            if (given != null)
            {
                var call = FirstThatCanThrow(body, made, given, guards, function, containing);

                return call == null
                    ? null
                    : $"'{local.Name}' is lost when '{NameOf(call)}' throws, before the method gives it away; dispose it in a 'catch' and throw again";
            }

            if (released.Count == 0)
            {
                return $"Nobody disposes '{local.Name}'; write 'using var'";
            }

            // the catch disposes it on the way of the exception, and a statement does it on the other one
            return guards.Count > 0 && released.Any(x => GuardOf(x) == null)
                ? null
                : $"'{local.Name}' is disposed on one path only: an exception, or the other path, passes its 'Dispose'; write 'using var'";
        }

        /// <summary>The first operation between the object and its new owner that can throw and that no guard covers.</summary>
        private static IOperation FirstThatCanThrow(IOperation body, IOperation made, IOperation given, List<ITryOperation> guards, ISymbol function, ISymbol containing)
        {
            return body.Descendants()
                .Where(x => x is IInvocationOperation or IObjectCreationOperation or IThrowOperation or IAwaitOperation)
                .Where(x => Starts(x) >= made.Syntax.Span.End && x.Syntax.Span.End <= Starts(given))
                .Where(x => !Disposables.IsRelease(x) && !IsPlatformQuestion(x) && !guards.Any(g => g.Syntax.Span.Contains(x.Syntax.Span)))
                .FirstOrDefault(x => SymbolEqualityComparer.Default.Equals(Operations.FunctionOf(x, containing), function));
        }

        private static DisposableUse UseOf(IOperation reference, Disposables disposables, ISymbol function, ISymbol containing)
        {
            if (!SymbolEqualityComparer.Default.Equals(Operations.FunctionOf(reference, containing), function))
            {
                return DisposableUse.IsInAnotherFunction;
            }

            var value = Whole(reference);

            switch (value.Parent)
            {
                case IUsingOperation statement when statement.Resources == value:
                case IVariableInitializerOperation { Parent: IVariableDeclaratorOperation { Symbol.IsUsing: true } }:
                case IArgumentOperation { Parent: IInvocationOperation { TargetMethod.Name: "ConfigureAwait" } }:
                    return DisposableUse.Holds;

                case IVariableInitializerOperation:
                case IReturnOperation:
                case ITupleOperation:
                case IArrayInitializerOperation:
                case ICollectionExpressionOperation:
                    return DisposableUse.GivesAway;

                case IAssignmentOperation assignment when assignment.Value == value && assignment.Target is not IDiscardOperation:
                    return DisposableUse.GivesAway;

                // Dispose(key, others);
                case IArgumentOperation { Parent: IInvocationOperation helper } when helper.TargetMethod.Name.StartsWith("Dispose", StringComparison.Ordinal):
                    return DisposableUse.Releases;

                case IArgumentOperation argument when GivesAway(argument, disposables):
                    return DisposableUse.GivesAway;

                case IInvocationOperation call when call.Instance == value && Disposables.IsRelease(call):
                case IConditionalAccessOperation access when access.Operation == value && Disposables.IsRelease(access.WhenNotNull):
                    return DisposableUse.Releases;

                default:
                    return DisposableUse.Borrows;
            }
        }

        /// <summary>
        /// The argument goes to a new owner: a constructor, a method that stores (<c>Add</c>, <c>Push</c>), and a method
        /// whose result can hold the object: a disposable one, or a type with a member of this type. A static method that
        /// gives its own type (<c>AsymmetricKeyPair.Create(pub, priv)</c>) is a constructor with a name.
        /// </summary>
        private static bool GivesAway(IArgumentOperation argument, Disposables disposables)
        {
            return argument.Parent is not IInvocationOperation call
                || Stores.Contains(call.TargetMethod.Name)
                || disposables.Is(call.Type)
                || HasAMemberFor(call.Type, Operations.Unwrap(argument.Value).Type)
                || (call.TargetMethod.IsStatic && SymbolEqualityComparer.Default.Equals(call.Type, call.TargetMethod.ContainingType))
                || (disposables.IsTask(call.Type) && call.Type is INamedTypeSymbol { TypeArguments.Length: 1 } task && disposables.Is(task.TypeArguments[0]));
        }

        /// <summary><c>CmsCheck</c> has a property for a certificate, so a method that gets a certificate and gives a <c>CmsCheck</c> can put it there.</summary>
        private static bool HasAMemberFor(ITypeSymbol result, ITypeSymbol given)
        {
            return result is INamedTypeSymbol { SpecialType: SpecialType.None }
                && given != null
                && result.GetMembers().Any(x => !x.IsStatic && SymbolEqualityComparer.Default.Equals((x as IPropertySymbol)?.Type ?? (x as IFieldSymbol)?.Type, given));
        }

        /// <summary><c>x</c> as one branch of <c>?:</c>, one arm of a <c>switch</c> expression or one side of <c>??</c>: the whole expression.</summary>
        private static IOperation Whole(IOperation value)
        {
            while (value.Parent is IParenthesizedOperation or IConversionOperation
                || (value.Parent is IConditionalOperation conditional && conditional.Type != null && conditional.Condition != value)
                || (value.Parent is ICoalesceOperation)
                || value.Parent is ISwitchExpressionArmOperation
                || (value.Parent is ISwitchExpressionOperation choice && choice.Value != value))
            {
                value = value.Parent;
            }

            return value;
        }

        /// <summary><c>builder.Append(x);</c>: the call gives its receiver back, and the receiver has an owner.</summary>
        private static bool GivesItsReceiver(IOperation made)
        {
            return made is IInvocationOperation { Instance: not null } call && SymbolEqualityComparer.Default.Equals(call.Instance.Type, call.Type);
        }

        /// <summary><c>OperatingSystem.IsLinux()</c>: it reads a constant.</summary>
        private static bool IsPlatformQuestion(IOperation operation)
        {
            return operation is IInvocationOperation { TargetMethod: { IsStatic: true, ContainingType: { Name: "OperatingSystem", ContainingNamespace: { Name: "System", ContainingNamespace.IsGlobalNamespace: true } } } };
        }

        private static bool IsInFinally(IOperation release)
        {
            return Handler(release) is (true, _);
        }

        /// <summary>The <c>try</c> whose <c>catch</c> holds <paramref name="release"/>; null for another place.</summary>
        private static ITryOperation GuardOf(IOperation release)
        {
            return Handler(release) is (false, { } guard) ? guard : null;
        }

        private static (bool IsFinally, ITryOperation Try) Handler(IOperation release)
        {
            for (IOperation child = release, parent = release.Parent; parent != null; child = parent, parent = parent.Parent)
            {
                if (parent is ICatchClauseOperation { Parent: ITryOperation guard })
                {
                    return (false, guard);
                }

                if (parent is ITryOperation last && last.Finally == child)
                {
                    return (true, last);
                }
            }

            return (false, null);
        }

        private static int Starts(IOperation operation)
        {
            return operation.Syntax.SpanStart;
        }

        private static string NameOf(IOperation operation)
        {
            return operation switch
            {
                IInvocationOperation call => call.TargetMethod.Name,
                IObjectCreationOperation made => "new " + made.Type?.Name,
                IAwaitOperation => "await",
                _ => "throw"
            };
        }
    }
}
