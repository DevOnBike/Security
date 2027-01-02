using Microsoft.CodeAnalysis;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// The types of the base class library that HMD003 needs, resolved once per compilation. A null
    /// property means that the type is not in the compilation under analysis.
    /// </summary>
    internal sealed class CultureSensitiveTypes
    {
        public CultureSensitiveTypes(Compilation compilation)
        {
            TimeSpan = compilation.GetTypeByMetadataName("System.TimeSpan");
            DateTimeOffset = compilation.GetTypeByMetadataName("System.DateTimeOffset");
            DateOnly = compilation.GetTypeByMetadataName("System.DateOnly");
            TimeOnly = compilation.GetTypeByMetadataName("System.TimeOnly");
            Half = compilation.GetTypeByMetadataName("System.Half");
            BigInteger = compilation.GetTypeByMetadataName("System.Numerics.BigInteger");
            FormatProvider = compilation.GetTypeByMetadataName("System.IFormatProvider");
            FormattableString = compilation.GetTypeByMetadataName("System.FormattableString");
            Formattable = compilation.GetTypeByMetadataName("System.IFormattable");
        }

        public INamedTypeSymbol TimeSpan { get; }

        public INamedTypeSymbol DateTimeOffset { get; }

        public INamedTypeSymbol DateOnly { get; }

        public INamedTypeSymbol TimeOnly { get; }

        public INamedTypeSymbol Half { get; }

        public INamedTypeSymbol BigInteger { get; }

        public INamedTypeSymbol FormatProvider { get; }

        public INamedTypeSymbol FormattableString { get; }

        public INamedTypeSymbol Formattable { get; }
    }
}
