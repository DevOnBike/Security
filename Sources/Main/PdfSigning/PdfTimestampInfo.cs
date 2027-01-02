using System.Security.Cryptography.X509Certificates;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>A verified RFC 3161 signature timestamp.</summary>
    public sealed class PdfTimestampInfo
    {
        /// <summary>Time asserted by the timestamp authority.</summary>
        public DateTimeOffset Time { get; init; }

        /// <summary>The timestamp's signature is valid and its message imprint matches the signature it stamps.</summary>
        public bool IsValid { get; init; }

        /// <summary>The authority's certificate, or null when it is not embedded.</summary>
        public X509Certificate2? Certificate { get; init; }

        /// <summary>
        /// Chain check of the authority's certificate, at the time of verification and against
        /// <see cref="PdfValidationOptions.TrustedTimestampCertificates"/> when those are given; null when chain validation was off.
        /// </summary>
        public bool? CertificateChainValid { get; init; }

        /// <summary>Why the timestamp is invalid, or null.</summary>
        public string? Error { get; init; }
    }
}
