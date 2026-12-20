using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// RFC 3161 client that encodes and checks the exchange with the platform's <see cref="Rfc3161TimestampRequest"/>.
    /// Sends the same request as <see cref="BouncyCastleTimestampClient"/>.
    /// </summary>
    public sealed class MicrosoftTimestampClient : AbstractTimestampClient
    {
        /// <inheritdoc />
        public MicrosoftTimestampClient(Uri authority, HttpClient httpClient = null)
            : base(authority, httpClient)
        {
        }

        private protected override byte[] EncodeRequest(byte[] imprint, HashAlgorithmName hashAlgorithm, byte[] nonce) =>
            CreateRequest(imprint, hashAlgorithm, nonce).Encode();

        private protected override byte[] DecodeResponse(byte[] response, byte[] imprint, HashAlgorithmName hashAlgorithm, byte[] nonce)
        {
            var request = CreateRequest(imprint, hashAlgorithm, nonce);

            // throws CryptographicException for a refused request, a foreign nonce or a different imprint
            var token = request.ProcessResponse(response, out _);

            return token.AsSignedCms().Encode();
        }

        private Rfc3161TimestampRequest CreateRequest(byte[] imprint, HashAlgorithmName hashAlgorithm, byte[] nonce) =>
            Rfc3161TimestampRequest.CreateFromHash(
                imprint,
                hashAlgorithm,
                PolicyOid is null ? null : new Oid(PolicyOid),
                nonce,
                requestSignerCertificates: true);
    }
}
