using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Tsp;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// RFC 3161 client that encodes and checks the exchange with Bouncy Castle.
    /// Sends the same request as <see cref="MicrosoftTimestampClient"/>, and like it accepts a token only when the
    /// signature of the token verifies with the authority's certificate inside the token (since 11.3.0; before, a token
    /// with a damaged or foreign signature was accepted and written into the document).
    /// </summary>
    public sealed class BouncyCastleTimestampClient : AbstractTimestampClient
    {
        /// <inheritdoc />
        public BouncyCastleTimestampClient(Uri authority, HttpClient? httpClient = null)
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

                // Validate(request) above compares fields of the answer with the request; it does not look at the signature.
                // This does: the certificate is the one the token names (ESSCertID), it may be used for time stamping, it
                // was valid at the stated time, and the signature over the token's content was made with its key. Whether
                // the authority is trusted is decided later, by the validator, against trust anchors.
                var authority = token.GetCertificates().EnumerateMatches(token.SignerID).FirstOrDefault()
                    ?? throw new CryptographicException("The time-stamping authority sent a token without its certificate.");

                // Before that check: Bouncy Castle checks the key of the certificate with arithmetic first, the authority
                // chose that key, and this work is outside the deadline of the request.
                using (var certificate = X509CertificateLoader.LoadCertificate(authority.GetEncoded()))
                {
                    if (PublicKeyBounds.Error(certificate, "The time-stamping authority's") is { } unfit)
                    {
                        throw new CryptographicException($"Invalid answer from the time-stamping authority: {unfit}");
                    }
                }

                token.Validate(authority);

                var encoded = token.ToCmsSignedData().GetEncoded("DER");

                EnsureTokenStructure(encoded);

                return encoded;
            }
            catch (Exception exception) when (exception is not (CryptographicException or OutOfMemoryException))
            {
                // The answer comes from the network. Whatever the parser raises for it (Bouncy Castle has several types for
                // that, InvalidOperationException among them) means one thing: this is not a valid answer.
                throw new CryptographicException($"Invalid answer from the time-stamping authority: {LibraryText.Of(exception)}", exception);
            }
        }

        /// <summary>
        /// Bouncy Castle reads several fields of a token by their position and accepts another content type or another
        /// tag there (an outer content type that is not SignedData, for example). Other readers, the platform's among
        /// them, refuse such a token, and a token a reader refuses makes the whole signature invalid for that reader.
        /// This walks the outer structure with the tags RFC 5652 gives it.
        /// </summary>
        private static void EnsureTokenStructure(byte[] token)
        {
            const string signedDataOid = "1.2.840.113549.1.7.2";
            const string tstInfoOid = "1.2.840.113549.1.9.16.1.4";

            var explicit0 = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
            var explicit1 = new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true);

            try
            {
                var outer = new AsnReader(token, AsnEncodingRules.BER);
                var contentInfo = outer.ReadSequence();

                outer.ThrowIfNotEmpty();

                if (contentInfo.ReadObjectIdentifier() != signedDataOid)
                {
                    throw new CryptographicException("The time-stamping authority sent a token that is not CMS SignedData.");
                }

                var wrapper = contentInfo.ReadSequence(explicit0);
                var signedData = wrapper.ReadSequence();

                wrapper.ThrowIfNotEmpty();
                contentInfo.ThrowIfNotEmpty();

                signedData.ReadInteger();

                var digests = signedData.ReadSetOf();

                while (digests.HasData)
                {
                    digests.ReadSequence().ReadObjectIdentifier();
                }

                var content = signedData.ReadSequence();

                if (content.ReadObjectIdentifier() != tstInfoOid)
                {
                    throw new CryptographicException("The time-stamping authority sent a token whose content is not a TSTInfo.");
                }

                var contentWrapper = content.ReadSequence(explicit0);

                contentWrapper.ReadOctetString();
                contentWrapper.ThrowIfNotEmpty();
                content.ThrowIfNotEmpty();

                if (signedData.HasData && signedData.PeekTag().HasSameClassAndValue(explicit0))
                {
                    signedData.ReadEncodedValue(); // certificates
                }

                if (signedData.HasData && signedData.PeekTag().HasSameClassAndValue(explicit1))
                {
                    signedData.ReadEncodedValue(); // revocation lists
                }

                var signers = signedData.ReadSetOf();

                while (signers.HasData)
                {
                    signers.ReadSequence();
                }

                signedData.ThrowIfNotEmpty();
            }
            catch (AsnContentException exception)
            {
                throw new CryptographicException($"Invalid answer from the time-stamping authority: {LibraryText.Of(exception)}", exception);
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
