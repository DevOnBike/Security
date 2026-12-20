using System.Security.Cryptography.X509Certificates;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// Settings for <see cref="Abstractions.IPdfSignatureValidator"/>.
    /// </summary>
    public sealed class PdfValidationOptions
    {
        /// <summary>
        /// Also build the signer certificate's chain (and the timestamp authority's). Off by default: without it
        /// only integrity and the signer binding are checked, which says nothing about <i>who</i> signed.
        /// </summary>
        public bool ValidateCertificateChain { get; init; }

        /// <summary>
        /// Trust anchors used when <see cref="ValidateCertificateChain"/> is on. When empty the operating
        /// system's trust store is used; when given, only these certificates are trusted.
        /// </summary>
        public X509Certificate2Collection TrustedCertificates { get; init; } = new();

        /// <summary>Revocation checking for the chain. Defaults to <see cref="X509RevocationMode.NoCheck"/> (no network access).</summary>
        public X509RevocationMode RevocationMode { get; init; } = X509RevocationMode.NoCheck;

        /// <summary>
        /// Time at which the chain must be valid. Defaults to the time proven by a valid signature
        /// timestamp, otherwise to now.
        /// </summary>
        public DateTimeOffset? VerificationTime { get; init; }
    }
}
