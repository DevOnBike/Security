using System.Formats.Asn1;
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

            // The bound of the Bouncy Castle client, at the same place (before the signature of the token is verified),
            // so that both clients refuse the same answers. The platform does not spend much on a large key.
            if (AuthorityKeyError(response) is { } unfit)
            {
                throw new CryptographicException($"Invalid answer from the time-stamping authority: {unfit}");
            }

            // throws CryptographicException for a refused request, a foreign nonce or a different imprint
            var token = request.ProcessResponse(response, out _);

            return token.AsSignedCms().Encode();
        }

        /// <summary>
        /// What <see cref="PublicKeyBounds"/> says about the certificate that the token of <paramref name="response"/>
        /// names; null when it says nothing, and also when the answer cannot be read here: then
        /// <c>ProcessResponse</c> refuses it with its own reason.
        /// </summary>
        private static string AuthorityKeyError(byte[] response)
        {
            try
            {
                // TimeStampResp ::= SEQUENCE { status PKIStatusInfo, timeStampToken ContentInfo OPTIONAL }
                var answer = new AsnReader(response, AsnEncodingRules.BER).ReadSequence();

                answer.ReadEncodedValue();

                if (!answer.HasData)
                {
                    return null;
                }

                return PublicKeyBounds.ErrorOfTheSignerOf(answer.ReadEncodedValue().ToArray(), "The time-stamping authority's", out _, out _, out _);
            }
            catch (AsnContentException)
            {
                return null;
            }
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
