using Microsoft.CodeAnalysis;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// The types of the base class library that HMD002 needs, resolved once per compilation. A null
    /// entry means that the type is not in the compilation under analysis.
    /// </summary>
    internal sealed class BlockingTypes
    {
        /// <summary>The awaiter types of <c>Task</c> and <c>ValueTask</c>, with and without <c>ConfigureAwait</c>.</summary>
        private static readonly string[] AwaiterNames =
        [
            "System.Runtime.CompilerServices.TaskAwaiter",
            "System.Runtime.CompilerServices.TaskAwaiter`1",
            "System.Runtime.CompilerServices.ValueTaskAwaiter",
            "System.Runtime.CompilerServices.ValueTaskAwaiter`1",
            "System.Runtime.CompilerServices.ConfiguredTaskAwaitable+ConfiguredTaskAwaiter",
            "System.Runtime.CompilerServices.ConfiguredTaskAwaitable`1+ConfiguredTaskAwaiter",
            "System.Runtime.CompilerServices.ConfiguredValueTaskAwaitable+ConfiguredValueTaskAwaiter",
            "System.Runtime.CompilerServices.ConfiguredValueTaskAwaitable`1+ConfiguredValueTaskAwaiter"
        ];

        private readonly INamedTypeSymbol[] _awaiters;

        public BlockingTypes(Compilation compilation)
        {
            Task = compilation.GetTypeByMetadataName("System.Threading.Tasks.Task");
            TaskOfResult = compilation.GetTypeByMetadataName("System.Threading.Tasks.Task`1");
            ValueTaskOfResult = compilation.GetTypeByMetadataName("System.Threading.Tasks.ValueTask`1");

            _awaiters = new INamedTypeSymbol[AwaiterNames.Length];

            for (var i = 0; i < AwaiterNames.Length; i++)
            {
                _awaiters[i] = compilation.GetTypeByMetadataName(AwaiterNames[i]);
            }
        }

        public INamedTypeSymbol Task { get; }

        public INamedTypeSymbol TaskOfResult { get; }

        public INamedTypeSymbol ValueTaskOfResult { get; }

        public bool IsAwaiter(INamedTypeSymbol type)
        {
            foreach (var awaiter in _awaiters)
            {
                if (Same(type, awaiter))
                {
                    return true;
                }
            }

            return false;
        }

        public static bool Same(INamedTypeSymbol type, INamedTypeSymbol known)
        {
            return type != null && known != null && SymbolEqualityComparer.Default.Equals(type, known);
        }
    }
}
