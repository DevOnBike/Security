using System.Security.Cryptography;

namespace DevOnBike.Heimdall.PdfSigning.Abstractions
{
    /// <summary>
    /// Obtains an RFC 3161 timestamp token from a time-stamping authority (TSA) for a message imprint.
    /// Used by <see cref="IPdfSigner"/> (through <see cref="PdfSigningOptions.TimestampClient"/>) to produce PAdES-B-T signatures.
    /// </summary>
    public interface ITimestampClient
    {
        /// <summary>
        /// Requests a timestamp over <paramref name="messageImprint"/>, the <paramref name="hashAlgorithm"/> digest of
        /// the data to stamp, and returns the DER-encoded <c>TimeStampToken</c> (a CMS <c>ContentInfo</c>) that includes
        /// the authority's certificate. Throws <see cref="CryptographicException"/> when the authority refuses or answers
        /// with something that does not belong to the request.
        /// </summary>
        byte[] GetTimestampToken(byte[] messageImprint, HashAlgorithmName hashAlgorithm);

        /// <summary>Asynchronous variant of <see cref="GetTimestampToken"/>.</summary>
        Task<byte[]> GetTimestampTokenAsync(byte[] messageImprint, HashAlgorithmName hashAlgorithm, CancellationToken cancellationToken = default);
    }
}
