using Microsoft.CodeAnalysis;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>What kind of exception a type is. Used by HMD004, HMD016 and HMD017.</summary>
    internal static class ExceptionTypes
    {
        /// <summary><c>System.Exception</c> or a type derived from it.</summary>
        public static bool IsException(ITypeSymbol type) => DerivesFrom(type, "Exception");

        /// <summary>The types of the platform for a call that the caller must correct.</summary>
        public static bool IsErrorOfTheCaller(ITypeSymbol type) => DerivesFrom(type, "ArgumentException") || DerivesFrom(type, "ObjectDisposedException");

        private static bool DerivesFrom(ITypeSymbol type, string name)
        {
            for (var current = type; current != null; current = current.BaseType)
            {
                if (current.Name == name && current.ContainingNamespace is { Name: "System", ContainingNamespace.IsGlobalNamespace: true })
                {
                    return true;
                }
            }

            return false;
        }
    }
}
