using System.Security.Cryptography;
using DevOnBike.Heimdall.Exceptions;

namespace DevOnBike.Heimdall.PdfSigning.Abstractions
{
    /// <summary>
    /// Obtains an RFC 3161 timestamp token from a time-stamping authority (TSA) for a message imprint.
    /// Used by <see cref="IPdfSigner"/> (through <see cref="PdfSigningOptions.TimestampClient"/>) to produce PAdES-B-T signatures.
    /// <para>
    /// The clients of this library accept plain <c>http</c> addresses, because many authorities offer nothing else, and
    /// while signing they only check that the answer belongs to the request and that the token's signature was made with
    /// the certificate inside the token, not who the authority is. Use an
    /// <c>https</c> address of an authority you trust where there is one. The token is checked against trust anchors
    /// later, when the document is validated with <see cref="PdfValidationOptions.ValidateCertificateChain"/> on.
    /// </para>
    /// </summary>
    public interface ITimestampClient
    {
        /// <summary>
        /// Requests a timestamp over <paramref name="messageImprint"/>, the <paramref name="hashAlgorithm"/> digest of
        /// the data to stamp, and returns the DER-encoded <c>TimeStampToken</c> (a CMS <c>ContentInfo</c>) that includes
        /// the authority's certificate. Throws <see cref="CryptographicException"/> when the authority refuses or answers
        /// with something that does not belong to the request. The clients of this library also throw
        /// <see cref="HttpRequestException"/> when the authority answers with an HTTP error status,
        /// <see cref="TimestampTimeoutException"/> (with a <see cref="TimeoutException"/> inside) when the authority does not
        /// answer completely within the client's time limit, and
        /// <see cref="ArgumentException"/> when the imprint does not have the length of a digest of that algorithm.
        /// </summary>
        byte[] GetTimestampToken(byte[] messageImprint, HashAlgorithmName hashAlgorithm);

        /// <summary>Asynchronous variant of <see cref="GetTimestampToken"/>.</summary>
        Task<byte[]> GetTimestampTokenAsync(byte[] messageImprint, HashAlgorithmName hashAlgorithm, CancellationToken cancellationToken = default);
    }
}
