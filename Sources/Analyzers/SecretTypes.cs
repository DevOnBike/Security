using Microsoft.CodeAnalysis;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// The types of <c>Sources/Main/Primitives</c> that the rules HMD007 to HMD011 read, found by their full names in
    /// one compilation. A type that the compilation does not have is <c>null</c>, and a rule then does nothing for
    /// it. So a rule is silent after a change of a name or of the namespace: the tests of the rules compile their
    /// snippets against the built library for that reason, and fail then.
    /// </summary>
    internal sealed class SecretTypes
    {
        public const string Namespace = "DevOnBike.Heimdall.Primitives";

        private SecretTypes(Compilation compilation)
        {
            SafeByteArray = compilation.GetTypeByMetadataName(Namespace + ".SafeByteArray");
            SafeByteSpan = compilation.GetTypeByMetadataName(Namespace + ".SafeByteSpan");
            ProtectedSecret = compilation.GetTypeByMetadataName(Namespace + ".ProtectedSecret");
            SealedSecret = compilation.GetTypeByMetadataName(Namespace + ".SealedSecret");
            SecretAccess = compilation.GetTypeByMetadataName(Namespace + ".SecretAccess");
            Secret = compilation.GetTypeByMetadataName("Microsoft.AspNetCore.DataProtection.ISecret");
            Collector = compilation.GetTypeByMetadataName("System.GC");
            Own = compilation.Assembly;
        }

        /// <summary>A struct over an array that <c>Dispose</c> wipes.</summary>
        public INamedTypeSymbol SafeByteArray { get; }

        /// <summary>A ref struct over a span that <c>Dispose</c> wipes.</summary>
        public INamedTypeSymbol SafeByteSpan { get; }

        public INamedTypeSymbol ProtectedSecret { get; }

        public INamedTypeSymbol SealedSecret { get; }

        /// <summary>The open read that <c>ProtectedSecret.Open</c> and <c>SealedSecret.Open</c> give.</summary>
        public INamedTypeSymbol SecretAccess { get; }

        /// <summary><c>ISecret</c> of ASP.NET Core Data Protection.</summary>
        public INamedTypeSymbol Secret { get; }

        public INamedTypeSymbol Collector { get; }

        public IAssemblySymbol Own { get; }

        public static SecretTypes From(Compilation compilation)
        {
            return new SecretTypes(compilation);
        }

        /// <summary><c>SafeByteArray</c> or <c>SafeByteSpan</c>: a buffer that lives inside one method and that <c>using</c> wipes.</summary>
        public bool IsBuffer(ITypeSymbol type)
        {
            return Is(type, SafeByteArray) || Is(type, SafeByteSpan);
        }

        /// <summary>
        /// A value that a <c>using</c> must end inside one method: a buffer (<see cref="IsBuffer"/>) or an open read
        /// (<c>SecretAccess</c>).
        /// </summary>
        public bool IsScoped(ITypeSymbol type)
        {
            return IsBuffer(type) || Is(type, SecretAccess);
        }

        /// <summary>A type with <c>Expose</c>: <c>ProtectedSecret</c> or <c>SealedSecret</c>.</summary>
        public bool IsHeldSecret(ITypeSymbol type)
        {
            return Is(type, ProtectedSecret) || Is(type, SealedSecret);
        }

        /// <summary><c>ISecret</c>, or a type that implements it.</summary>
        public bool IsSecret(ITypeSymbol type)
        {
            return Secret != null
                && type != null
                && (Is(type, Secret) || type.AllInterfaces.Any(x => Is(x, Secret)));
        }

        public static bool Is(ITypeSymbol type, INamedTypeSymbol expected)
        {
            return expected != null && SymbolEqualityComparer.Default.Equals(type?.OriginalDefinition, expected);
        }
    }
}
