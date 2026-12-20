using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// PDF signer whose CMS signature is produced by the platform (<see cref="SignedCms"/>).
    /// Works with certificates whose private key lives in the OS key store or a hardware token,
    /// because the key never has to be exported.
    /// Byte-for-byte equivalent in structure to <see cref="BouncyCastlePdfSigner"/>.
    /// </summary>
    public sealed class MicrosoftPdfSigner : AbstractPdfSigner
    {
        /// <inheritdoc />
        protected override byte[] CreateDetachedSignature(byte[] content, PdfSigningOptions options)
        {
            var signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, options.Certificate)
            {
                DigestAlgorithm = new Oid(PdfSigningAttributes.GetDigestOid(options.HashAlgorithm)),
                IncludeOption = X509IncludeOption.EndCertOnly
            };

            foreach (var certificate in options.AdditionalCertificates)
            {
                signer.Certificates.Add(certificate);
            }

            signer.SignedAttributes.Add(new AsnEncodedData(
                new Oid(PdfSigningAttributes.SigningCertificateV2Oid),
                PdfSigningAttributes.EncodeSigningCertificateV2(options.Certificate, options.HashAlgorithm)));

            var cms = new SignedCms(new ContentInfo(content), detached: true);

            cms.ComputeSignature(signer);

            return cms.Encode();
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
