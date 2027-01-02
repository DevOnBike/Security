using System.Security.Cryptography.X509Certificates;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>What an implementation found out about one detached CMS signature.</summary>
    internal sealed class CmsCheck
    {
        public bool SignatureValid { get; init; }

        public string? Error { get; init; }

        /// <summary>The signer's certificate as embedded in the CMS.</summary>
        public X509Certificate2? Signer { get; init; }

        /// <summary>OID of the digest algorithm the signer used over the signed attributes.</summary>
        public string? DigestAlgorithmOid { get; init; }

        /// <summary>All certificates embedded in the CMS (candidates for chain building).</summary>
        public X509Certificate2Collection Certificates { get; init; } = new();

        /// <summary>DER value of the signed <c>signingCertificateV2</c> attribute, or null.</summary>
        public byte[]? SigningCertificateV2 { get; init; }

        /// <summary>DER value of the signed <c>signingCertificate</c> (SHA-1) attribute, or null.</summary>
        public byte[]? SigningCertificateV1 { get; init; }

        /// <summary>The signature timestamp token found in the unsigned attributes, verified, or null when absent.</summary>
        public TimestampCheck? Timestamp { get; init; }

        /// <summary>
        /// Every value of every signed <c>content-type</c> attribute, as an OID (null for a value that is not one).
        /// Empty when the signature has no such attribute.
        /// </summary>
        public IReadOnlyList<string?> SignedContentTypeOids { get; init; } = [];

        /// <summary>Whether the signature has signed attributes at all (without them it is over the content itself).</summary>
        public bool HasSignedAttributes { get; init; }
    }
}
