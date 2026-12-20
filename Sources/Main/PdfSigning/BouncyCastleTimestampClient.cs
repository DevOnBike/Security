using System.Security.Cryptography;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Tsp;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// RFC 3161 client that encodes and checks the exchange with Bouncy Castle.
    /// Sends the same request as <see cref="MicrosoftTimestampClient"/>.
    /// </summary>
    public sealed class BouncyCastleTimestampClient : AbstractTimestampClient
    {
        /// <inheritdoc />
        public BouncyCastleTimestampClient(Uri authority, HttpClient httpClient = null)
            : base(authority, httpClient)
        {
        }

        private protected override byte[] EncodeRequest(byte[] imprint, HashAlgorithmName hashAlgorithm, byte[] nonce) =>
            CreateRequest(imprint, hashAlgorithm, nonce).GetEncoded();

        private protected override byte[] DecodeResponse(byte[] response, byte[] imprint, HashAlgorithmName hashAlgorithm, byte[] nonce)
        {
            try
            {
                var timeStampResponse = new TimeStampResponse(response);

                // status must be granted, nonce and imprint must be the request's
                timeStampResponse.Validate(CreateRequest(imprint, hashAlgorithm, nonce));

                var token = timeStampResponse.TimeStampToken
                    ?? throw new CryptographicException("The time-stamping authority granted the request but sent no token.");

                return token.ToCmsSignedData().GetEncoded("DER");
            }
            catch (Exception exception) when (exception is TspException or IOException or ArgumentException or InvalidCastException
                                                  or Org.BouncyCastle.Asn1.Asn1ParsingException or Org.BouncyCastle.Cms.CmsException)
            {
                throw new CryptographicException($"Invalid answer from the time-stamping authority: {exception.Message}", exception);
            }
        }

        private TimeStampRequest CreateRequest(byte[] imprint, HashAlgorithmName hashAlgorithm, byte[] nonce)
        {
            var generator = new TimeStampRequestGenerator();

            generator.SetCertReq(true);

            if (PolicyOid is not null)
            {
                generator.SetReqPolicy(new Org.BouncyCastle.Asn1.DerObjectIdentifier(PolicyOid));
            }

            return generator.Generate(PdfSigningAttributes.GetDigestOid(hashAlgorithm), imprint, new BigInteger(1, nonce));
        }
    }
}
