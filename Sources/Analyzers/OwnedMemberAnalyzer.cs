using System.Collections.Concurrent;
using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// HMD021 - a type makes a disposable object for one of its members and does not dispose it.
    ///
    /// <para><c>private readonly IncrementalHash _hash = IncrementalHash.CreateHash(...);</c> makes the type the owner of
    /// the hash. The rule reports the member when the type has no <c>Dispose</c>, so its user cannot release anything,
    /// and when the type has one that forgets the member, for example after a new field.</para>
    ///
    /// <para>A member counts as disposed when the code of the type calls <c>Dispose</c>, <c>DisposeAsync</c> or <c>Close</c> on
    /// it, on a part of it, or on a local that got it (<c>Interlocked.Exchange(ref _hash, null)?.Dispose()</c> too), holds it
    /// in a <c>using</c>, or gives it to a method from inside <c>Dispose</c>.</para>
    ///
    /// <para>Limits: an object that the constructor gets as an argument has another owner or has none that the code names, so
    /// the rule says nothing about it. A static member lives as long as the process and is not read. A collection of
    /// disposable objects is not seen.</para>
    /// </summary>
    [DiagnosticAnalyzer(LanguageNames.CSharp)]
    public sealed class OwnedMemberAnalyzer : DiagnosticAnalyzer
    {
        public const string DiagnosticId = "HMD021";

        private static readonly DiagnosticDescriptor Rule = new(
            DiagnosticId,
            title: "a type does not dispose what it makes",
            messageFormat: "{0}",
            category: "Reliability",
            defaultSeverity: DiagnosticSeverity.Warning,
            isEnabledByDefault: true,
            description: "A type that makes a disposable object for a member owns it: it implements IDisposable, and its Dispose disposes the member.");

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

            context.RegisterSymbolStartAction(x => OnTypeStart(x, disposables), SymbolKind.NamedType);
        }

        private static void OnTypeStart(SymbolStartAnalysisContext context, Disposables disposables)
        {
            var type = (INamedTypeSymbol)context.Symbol;
            var made = new ConcurrentDictionary<ISymbol, string>(SymbolEqualityComparer.Default);
            var released = new ConcurrentDictionary<ISymbol, bool>(SymbolEqualityComparer.Default);

            context.RegisterOperationAction(
                x => Keep(made, type, disposables, x.Operation),
                OperationKind.SimpleAssignment,
                OperationKind.CoalesceAssignment,
                OperationKind.FieldInitializer,
                OperationKind.PropertyInitializer);

            context.RegisterOperationAction(
                x =>
                {
                    foreach (var member in Released(x.Operation, x.ContainingSymbol).SelectMany(MembersIn))
                    {
                        released.TryAdd(member, true);
                    }
                },
                OperationKind.Invocation,
                OperationKind.Using,
                OperationKind.UsingDeclaration);

            context.RegisterSymbolEndAction(x => Report(x, type, disposables, made, released));
        }

        private static void Keep(ConcurrentDictionary<ISymbol, string> made, INamedTypeSymbol type, Disposables disposables, IOperation operation)
        {
            var (members, value) = operation switch
            {
                IFieldInitializerOperation field => (field.InitializedFields.Cast<ISymbol>(), field.Value),
                IPropertyInitializerOperation property => (property.InitializedProperties.Cast<ISymbol>(), property.Value),
                IAssignmentOperation { Target: IMemberReferenceOperation { Instance: IInstanceReferenceOperation { ReferenceKind: InstanceReferenceKind.ContainingTypeInstance } } member } assignment
                    => ([member.Member], assignment.Value),
                _ => (Enumerable.Empty<ISymbol>(), null)
            };

            if (value == null || Operations.Choices(value).FirstOrDefault(disposables.IsMade) is not { } created)
            {
                return;
            }

            foreach (var member in members.Where(x => !x.IsStatic && SymbolEqualityComparer.Default.Equals(x.ContainingType, type) && IsStored(x)))
            {
                made.TryAdd(member, created.Type.Name);
            }
        }

        /// <summary>A field, or a property that the compiler makes a field for. The setter of another property is code of its own.</summary>
        private static bool IsStored(ISymbol member)
        {
            return member is IFieldSymbol
                || (member is IPropertySymbol && member.ContainingType.GetMembers().OfType<IFieldSymbol>().Any(x => SymbolEqualityComparer.Default.Equals(x.AssociatedSymbol, member)));
        }

        /// <summary>The expressions that <paramref name="operation"/> releases.</summary>
        private static IEnumerable<IOperation> Released(IOperation operation, ISymbol containing)
        {
            switch (operation)
            {
                case IInvocationOperation call when Disposables.IsRelease(call):
                    return [Disposables.Released(call)];

                case IInvocationOperation call when IsDispose(containing):
                    return call.Arguments.Select(x => x.Value);

                case IUsingOperation statement:
                    return [statement.Resources];

                case IUsingDeclarationOperation declaration:
                    return [declaration.DeclarationGroup];

                default:
                    return [];
            }
        }

        private static bool IsDispose(ISymbol method)
        {
            return method is IMethodSymbol { MethodKind: MethodKind.Destructor }
                || method.Name.Split('.').Last().StartsWith("Dispose", StringComparison.Ordinal);
        }

        /// <summary>The members that <paramref name="released"/> reads, also through a local that got one in its declaration, and before a <c>?.</c>.</summary>
        private static IEnumerable<ISymbol> MembersIn(IOperation released)
        {
            if (released == null)
            {
                yield break;
            }

            foreach (var part in released.DescendantsAndSelf())
            {
                switch (part)
                {
                    case IFieldReferenceOperation or IPropertyReferenceOperation:
                        yield return ((IMemberReferenceOperation)part).Member;
                        break;

                    case ILocalReferenceOperation local:
                        foreach (var behind in Operations.InitializerOf(local.Local, local)?.DescendantsAndSelf().OfType<IMemberReferenceOperation>() ?? [])
                        {
                            yield return behind.Member;
                        }

                        break;

                    case IConditionalAccessInstanceOperation placeholder:
                        foreach (var before in Disposables.BeforeTheQuestionMark(placeholder)?.DescendantsAndSelf().OfType<IMemberReferenceOperation>() ?? [])
                        {
                            yield return before.Member;
                        }

                        break;
                }
            }
        }

        private static void Report(
            SymbolAnalysisContext context,
            INamedTypeSymbol type,
            Disposables disposables,
            ConcurrentDictionary<ISymbol, string> made,
            ConcurrentDictionary<ISymbol, bool> released)
        {
            // a ref struct can have a Dispose without the interface
            var canDispose = disposables.Is(type) || type.GetMembers("Dispose").OfType<IMethodSymbol>().Any(x => x.Parameters.IsEmpty && !x.IsStatic);

            foreach (var member in made.Where(x => !released.ContainsKey(x.Key)))
            {
                var text = canDispose
                    ? $"'Dispose' of '{type.Name}' does not dispose '{member.Key.Name}', a '{member.Value}' that the type makes"
                    : $"'{type.Name}' makes the '{member.Value}' in '{member.Key.Name}' and has no 'Dispose'; implement 'IDisposable'";

                context.ReportDiagnostic(Diagnostic.Create(Rule, member.Key.Locations[0], text));
            }
        }
    }
}
