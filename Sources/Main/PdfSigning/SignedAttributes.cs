using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// Checks a detached CMS signature with the platform when the digest of the content is known already.
    ///
    /// <para><see cref="SignedCms"/> takes the content only, and digests it again for each signature. A signature with
    /// signed attributes has two parts (RFC 5652, section 5.4): one attribute holds the digest of the content, and the signature value
    /// is over the encoded attributes. The first part is a comparison, which is done here. For the second the platform gets a
    /// structure whose content is the encoded attributes, with the signer, the algorithms and the signature value of the original. A
    /// signature without signed attributes is over its content, so the platform verifies the same bytes, with the same key and
    /// the same algorithm, as it does for the original structure.</para>
    /// </summary>
    internal static class SignedAttributes
    {
        private const string MessageDigestOid = "1.2.840.113549.1.9.4";

        private static readonly Asn1Tag Tag0 = new(TagClass.ContextSpecific, 0, isConstructed: true);

        /// <summary>The reason why the signature is not valid; null when it is.</summary>
        /// <param name="cms">The encoded structure, with exactly one signer that has signed attributes.</param>
        /// <param name="certificate">The certificate of that signer, from the structure.</param>
        /// <param name="contentDigest">The digest of the content, made with the digest algorithm that the signer names.</param>
        public static string? Error(byte[] cms, X509Certificate2 certificate, ReadOnlySpan<byte> contentDigest)
        {
            try
            {
                var signer = EncodedSigner.Read(cms);

                if (DigestError(signer, contentDigest) is { } wrongDigest)
                {
                    return wrongDigest;
                }

                // RFC 5652 puts the signature over the DER encoding, whose SET is sorted. Some programs sign the order in which
                // they wrote the attributes, and the platform accepts that too.
                var error = SignatureError(signer, certificate, Encode(signer, sorted: true));

                return error is null ? null : SignatureError(signer, certificate, Encode(signer, sorted: false)) is null ? null : error;
            }
            catch (Exception exception) when (exception is AsnContentException or ArgumentException or InvalidOperationException)
            {
                return LibraryText.Of(exception);
            }
        }

        /// <summary>
        /// Null when the attributes hold <paramref name="contentDigest"/> as their one digest. RFC 5652, section 11.2, allows one
        /// digest attribute with one value; the platform also takes several that are equal, and Bouncy Castle does not.
        /// </summary>
        private static string? DigestError(EncodedSigner signer, ReadOnlySpan<byte> contentDigest)
        {
            var digests = signer.Attributes.Where(x => x.Type == MessageDigestOid).ToList();

            if (digests is not [{ Values: [var value] }])
            {
                return "The signed attributes do not hold exactly one digest.";
            }

            return CryptographicOperations.FixedTimeEquals(new AsnReader(value, AsnEncodingRules.BER).ReadOctetString(), contentDigest)
                ? null
                : "The signed digest is not the digest of the document.";
        }

        private static string? SignatureError(EncodedSigner signer, X509Certificate2 certificate, byte[] encodedAttributes)
        {
            var overAttributes = new SignedCms(new ContentInfo(encodedAttributes), detached: true);

            try
            {
                overAttributes.Decode(WithoutAttributes(signer, certificate));
                overAttributes.SignerInfos[0].CheckSignature(verifySignatureOnly: true);

                return null;
            }
            catch (CryptographicException exception)
            {
                return LibraryText.Of(exception);
            }
        }

        /// <summary>The SET OF attributes as it is signed, in DER or in the order of the structure.</summary>
        private static byte[] Encode(EncodedSigner signer, bool sorted)
        {
            var writer = new AsnWriter(AsnEncodingRules.DER);

            using (sorted ? writer.PushSetOf() : writer.PushSequence())
            {
                foreach (var (type, values) in signer.Attributes)
                {
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier(type);

                        using (writer.PushSetOf())
                        {
                            foreach (var value in values)
                            {
                                writer.WriteEncodedValue(value.Span);
                            }
                        }
                    }
                }
            }

            var encoded = writer.Encode();

            encoded[0] = 0x31; // SET OF, also where the writer must not sort

            return encoded;
        }

        /// <summary>Signed data with the signer of the original, without its attributes, and with one certificate: the one whose key was judged.</summary>
        private static byte[] WithoutAttributes(EncodedSigner signer, X509Certificate2 certificate)
        {
            var writer = new AsnWriter(AsnEncodingRules.BER);

            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(AbstractPdfSignatureValidator.SignedDataContentTypeOid);

                using (writer.PushSequence(Tag0))
                using (writer.PushSequence())
                {
                    writer.WriteEncodedValue(signer.DataVersion.Span);

                    using (writer.PushSetOf())
                    {
                        writer.WriteEncodedValue(signer.DigestAlgorithm.Span);
                    }

                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier(AbstractPdfSignatureValidator.DataContentTypeOid);
                    }

                    using (writer.PushSetOf(Tag0))
                    {
                        writer.WriteEncodedValue(certificate.RawData);
                    }

                    using (writer.PushSetOf())
                    using (writer.PushSequence())
                    {
                        writer.WriteEncodedValue(signer.Version.Span);
                        writer.WriteEncodedValue(signer.Identifier.Span);
                        writer.WriteEncodedValue(signer.DigestAlgorithm.Span);
                        writer.WriteEncodedValue(signer.SignatureAlgorithm.Span);
                        writer.WriteEncodedValue(signer.Signature.Span);
                    }
                }
            }

            return writer.Encode();
        }
    }
}
