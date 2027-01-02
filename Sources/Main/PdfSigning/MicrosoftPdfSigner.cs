using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using DevOnBike.Heimdall.Exceptions;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// PDF signer whose CMS signature is produced by the platform (<see cref="SignedCms"/>).
    /// Works with certificates whose private key lives in the OS key store or a hardware token,
    /// because the key never has to be exported, and with a key that the application keeps in a vault
    /// (<see cref="PdfSigningOptions.PrivateKey"/>).
    /// Byte-for-byte equivalent in structure to <see cref="BouncyCastlePdfSigner"/>.
    /// </summary>
    public sealed class MicrosoftPdfSigner : AbstractPdfSigner
    {
        /// <inheritdoc />
        /// <remarks>
        /// <see cref="SignedCms"/> insists on digesting the content itself, which would force the whole document into memory,
        /// so the <c>SignedData</c> is assembled here (RFC 5652) and only the signature over the signed attributes is
        /// delegated to the key (<see cref="RSA"/> or <see cref="ECDsa"/>, so non-exportable and hardware-backed keys work).
        /// </remarks>
        protected override byte[] CreateDetachedSignature(byte[] digest, PdfSigningOptions options)
        {
            var certificate = options.Certificate;
            var digestOid = PdfSigningAttributes.GetDigestOid(options.HashAlgorithm);

            // signed attributes: contentType, messageDigest, signingCertificateV2 (DER SET OF, sorted by the writer)
            var attributes = new AsnWriter(AsnEncodingRules.DER);

            attributes.PushSetOf();
            WriteAttribute(attributes, "1.2.840.113549.1.9.3", writer => writer.WriteObjectIdentifier(DataOid));
            WriteAttribute(attributes, "1.2.840.113549.1.9.4", writer => writer.WriteOctetString(digest));
            WriteAttribute(attributes, PdfSigningAttributes.SigningCertificateV2Oid,
                writer => writer.WriteEncodedValue(PdfSigningAttributes.EncodeSigningCertificateV2(certificate, options.HashAlgorithm)));
            attributes.PopSetOf();

            var signedAttributes = attributes.Encode(); // the signature covers this encoding with its SET tag (0x31)
            var (signature, signatureAlgorithm, nullParameters) = SignAttributes(options, signedAttributes);

            var cms = new AsnWriter(AsnEncodingRules.DER);

            cms.PushSequence(); // ContentInfo
            cms.WriteObjectIdentifier("1.2.840.113549.1.7.2");
            cms.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
            cms.PushSequence(); // SignedData
            cms.WriteInteger(1);

            cms.PushSetOf(); // digestAlgorithms
            WriteAlgorithm(cms, digestOid, nullParameters: false);
            cms.PopSetOf();

            cms.PushSequence(); // encapContentInfo: detached, so no eContent
            cms.WriteObjectIdentifier(DataOid);
            cms.PopSequence();

            var certificatesTag = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);

            cms.PushSetOf(certificatesTag);
            cms.WriteEncodedValue(certificate.RawData);

            foreach (var additional in options.AdditionalCertificates)
            {
                cms.WriteEncodedValue(additional.RawData);
            }

            cms.PopSetOf(certificatesTag);

            cms.PushSetOf(); // signerInfos
            cms.PushSequence(); // SignerInfo
            cms.WriteInteger(1);
            cms.PushSequence(); // IssuerAndSerialNumber
            cms.WriteEncodedValue(certificate.IssuerName.RawData);
            cms.WriteIntegerUnsigned(certificate.SerialNumberBytes.Span);
            cms.PopSequence();
            WriteAlgorithm(cms, digestOid, nullParameters: false);

            // signedAttrs [0] IMPLICIT: the same bytes with the context tag instead of SET
            var implicitAttributes = (byte[])signedAttributes.Clone();

            implicitAttributes[0] = 0xA0;
            cms.WriteEncodedValue(implicitAttributes);

            WriteAlgorithm(cms, signatureAlgorithm, nullParameters);
            cms.WriteOctetString(signature);
            cms.PopSequence();
            cms.PopSetOf();

            cms.PopSequence(); // SignedData
            cms.PopSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
            cms.PopSequence(); // ContentInfo

            return cms.Encode();
        }

        private const string DataOid = "1.2.840.113549.1.7.1";

        private static (byte[] Signature, string Algorithm, bool NullParameters) SignAttributes(
            PdfSigningOptions options, byte[] signedAttributes)
        {
            var hash = options.HashAlgorithm;

            if (CertificateKey.Rsa(options) is { } rsa)
            {
                using (rsa)
                {
                    // rsaEncryption: the hash is named by the digestAlgorithm of the SignerInfo (RFC 5652, 10.2.2)
                    return (rsa.SignData(signedAttributes, hash, RSASignaturePadding.Pkcs1), "1.2.840.113549.1.1.1", true);
                }
            }

            if (CertificateKey.Ecdsa(options) is { } ecdsa)
            {
                using (ecdsa)
                {
                    var algorithm = hash == HashAlgorithmName.SHA256 ? "1.2.840.10045.4.3.2"
                        : hash == HashAlgorithmName.SHA384 ? "1.2.840.10045.4.3.3"
                        : "1.2.840.10045.4.3.4";

                    return (ecdsa.SignData(signedAttributes, hash, DSASignatureFormat.Rfc3279DerSequence), algorithm, false);
                }
            }

            throw UnsupportedAlgorithmException.SigningCertificateKey();
        }

        private static void WriteAlgorithm(AsnWriter writer, string oid, bool nullParameters)
        {
            writer.PushSequence();
            writer.WriteObjectIdentifier(oid);

            if (nullParameters)
            {
                writer.WriteNull();
            }

            writer.PopSequence();
        }

        private static void WriteAttribute(AsnWriter writer, string oid, Action<AsnWriter> writeValue)
        {
            writer.PushSequence();
            writer.WriteObjectIdentifier(oid);
            writer.PushSetOf();
            writeValue(writer);
            writer.PopSetOf();
            writer.PopSequence();
        }

        /// <inheritdoc />
        protected override byte[] GetSignatureValue(byte[] cms)
        {
            var signed = new SignedCms();

            signed.Decode(cms);

            return signed.SignerInfos[0].GetSignature();
        }

        /// <inheritdoc />
        protected override byte[] AddSignatureTimestamp(byte[] cms, byte[] timestampToken)
        {
            var signed = new SignedCms();

            signed.Decode(cms);
            signed.SignerInfos[0].AddUnsignedAttribute(new AsnEncodedData(new Oid(AbstractPdfSignatureValidator.SignatureTimeStampOid), timestampToken));

            return signed.Encode();
        }
    }
}
