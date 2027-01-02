using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Operations;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// What the rules HMD019 to HMD022 ask about <c>IDisposable</c> in one compilation: which type has something to
    /// release, which expression makes a new object, and which call releases one.
    /// </summary>
    internal sealed class Disposables
    {
        private readonly ImmutableArray<INamedTypeSymbol> _interfaces;
        private readonly ImmutableArray<INamedTypeSymbol> _tasks;
        private readonly INamedTypeSymbol _writerScope;
        private readonly SecretTypes _secrets;

        private Disposables(Compilation compilation)
        {
            _interfaces = Types(compilation, "System.IDisposable", "System.IAsyncDisposable");
            _tasks = Types(
                compilation,
                "System.Threading.Tasks.Task",
                "System.Threading.Tasks.Task`1",
                "System.Threading.Tasks.ValueTask",
                "System.Threading.Tasks.ValueTask`1");
            _writerScope = compilation.GetTypeByMetadataName("System.Formats.Asn1.AsnWriter+Scope");
            _secrets = SecretTypes.From(compilation);
            Own = compilation.Assembly;
        }

        public IAssemblySymbol Own { get; }

        public static Disposables From(Compilation compilation)
        {
            return new Disposables(compilation);
        }

        /// <summary>
        /// The type has a <c>Dispose</c> that somebody must call. Not in this set: a task (the platform says that nobody
        /// has to dispose one), the scope of <c>AsnWriter.PushSequence()</c> (it only closes the sequence, and
        /// <c>PopSequence</c> does the same), and the buffers and open reads of <c>Primitives/</c>, which have stricter
        /// rules of their own (HMD007 to HMD010).
        /// </summary>
        public bool Is(ITypeSymbol type)
        {
            if (type == null || IsTask(type) || _secrets.IsScoped(type) || SecretTypes.Is(type, _writerScope))
            {
                return false;
            }

            return type is ITypeParameterSymbol parameter
                ? parameter.ConstraintTypes.Any(Is)
                : IsInterface(type) || type.AllInterfaces.Any(IsInterface);
        }

        public bool IsTask(ITypeSymbol type)
        {
            return _tasks.Any(x => SecretTypes.Is(type, x));
        }

        /// <summary>
        /// The expression makes an object that its reader now owns: <c>new</c>, and a call (or the <c>await</c> of one) that
        /// gives a disposable type. That is the convention of the platform: a method gives the object away, and a property
        /// keeps it. A method whose declared return type is a type parameter (<c>First()</c>, <c>Pop()</c>,
        /// <c>GetValueOrDefault()</c>) gives an object that was there before.
        /// </summary>
        public bool IsMade(IOperation operation)
        {
            if (!Is(operation.Type))
            {
                return false;
            }

            switch (operation)
            {
                case IObjectCreationOperation:
                    return true;
                case IInvocationOperation call:
                    return !GivesATypeParameter(call.TargetMethod);
                case IAwaitOperation wait:
                    return Awaited(wait.Operation) is not IInvocationOperation awaited || !GivesATypeParameter(awaited.TargetMethod);
                default:
                    return false;
            }
        }

        /// <summary>A call of <c>Dispose</c>, <c>DisposeAsync</c> or <c>Close</c> without arguments.</summary>
        public static bool IsRelease(IOperation operation)
        {
            return operation is IInvocationOperation
            {
                Instance: not null,
                TargetMethod: { Name: "Dispose" or "DisposeAsync" or "Close", Parameters.Length: 0 }
            };
        }

        /// <summary>The object that the call <paramref name="release"/> releases; for <c>x?.Dispose()</c> it is <c>x</c>.</summary>
        public static IOperation Released(IInvocationOperation release)
        {
            var instance = Operations.Unwrap(release.Instance);

            return instance is IConditionalAccessInstanceOperation ? Operations.Unwrap(BeforeTheQuestionMark(instance)) : instance;
        }

        /// <summary>The <c>x</c> of <c>x?.Y</c> for the placeholder that stands for it inside <c>.Y</c>.</summary>
        public static IOperation BeforeTheQuestionMark(IOperation placeholder)
        {
            for (IOperation child = placeholder, parent = placeholder.Parent; parent != null; child = parent, parent = parent.Parent)
            {
                if (parent is IConditionalAccessOperation access && access.WhenNotNull == child)
                {
                    return access.Operation;
                }
            }

            return null;
        }

        private static IOperation Awaited(IOperation task)
        {
            task = Operations.Unwrap(task);

            return task is IInvocationOperation { TargetMethod.Name: "ConfigureAwait", Instance: not null } configured
                ? Operations.Unwrap(configured.Instance)
                : task;
        }

        /// <summary><c>T Pop()</c>, and <c>Task&lt;T&gt; ReadAsync()</c>.</summary>
        private static bool GivesATypeParameter(IMethodSymbol method)
        {
            var type = method.OriginalDefinition.ReturnType;

            return type is ITypeParameterSymbol || (type is INamedTypeSymbol { TypeArguments.Length: 1 } task && task.Name.EndsWith("Task", StringComparison.Ordinal) && task.TypeArguments[0] is ITypeParameterSymbol);
        }

        private bool IsInterface(ITypeSymbol type)
        {
            return _interfaces.Any(x => SecretTypes.Is(type, x));
        }

        private static ImmutableArray<INamedTypeSymbol> Types(Compilation compilation, params string[] names)
        {
            return names.Select(compilation.GetTypeByMetadataName).Where(x => x != null).ToImmutableArray();
        }
    }
}
