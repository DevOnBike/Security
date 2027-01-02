using System.Security.Cryptography.X509Certificates;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>What an implementation found out about the RFC 3161 token of a signature.</summary>
    internal sealed class TimestampCheck
    {
        public DateTimeOffset Time { get; init; }

        /// <summary>Token signature valid and message imprint equal to the digest of the stamped signature value.</summary>
        public bool Valid { get; init; }

        public string? Error { get; init; }

        public X509Certificate2? Certificate { get; init; }

        public X509Certificate2Collection Certificates { get; init; } = new();

        /// <summary>OID of the digest algorithm the authority used over the signed attributes of the token.</summary>
        public string? DigestAlgorithmOid { get; init; }

        /// <summary>OID of the hash algorithm of the message imprint (the digest of the stamped signature value).</summary>
        public string? ImprintAlgorithmOid { get; init; }
    }
}
