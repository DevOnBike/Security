using System.Security.Cryptography;
using DevOnBike.Heimdall.Primitives;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.Collections;
using Org.BouncyCastle.X509;
using BcAttribute = Org.BouncyCastle.Asn1.Cms.Attribute;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// PDF signer whose CMS signature is produced by Bouncy Castle.
    /// Needs an exportable private key (it is exported once to PKCS#8 into a wiped buffer),
    /// so use <see cref="MicrosoftPdfSigner"/> for non-exportable or hardware-backed keys. Bouncy Castle keeps the key
    /// in objects that nobody wipes, so use <see cref="MicrosoftPdfSigner"/> also where a dump of the process must not
    /// hold a key that came from <see cref="PdfSigningOptions.PrivateKey"/>.
    /// </summary>
    public sealed class BouncyCastlePdfSigner : AbstractPdfSigner
    {
        /// <inheritdoc />
        protected override byte[] CreateDetachedSignature(byte[] digest, PdfSigningOptions options)
        {
            var certificate = options.Certificate;
            var bcCertificate = new X509CertificateParser().ReadCertificate(certificate.RawData);

            AsymmetricKeyParameter privateKey;
            string algorithm;

            if (CertificateKey.Rsa(options) is { } rsa)
            {
                using (rsa)
                {
                    privateKey = ImportKey(rsa);
                }

                algorithm = options.HashAlgorithm.Name + "withRSA";
            }
            else if (CertificateKey.Ecdsa(options) is { } ecdsa)
            {
                using (ecdsa)
                {
                    privateKey = ImportKey(ecdsa);
                }

                algorithm = options.HashAlgorithm.Name + "withECDSA";
            }
            else
            {
                throw new NotSupportedException("Only RSA and ECDSA signing certificates are supported.");
            }

            var signerInfoGenerator = new SignerInfoGeneratorBuilder()
                .WithSignedAttributeGenerator(new PdfSignedAttributeGenerator(
                    digest,
                    PdfSigningAttributes.EncodeSigningCertificateV2(certificate, options.HashAlgorithm)))
                .Build(new Asn1SignatureFactory(algorithm, privateKey), bcCertificate);

            var certificates = new List<Org.BouncyCastle.X509.X509Certificate> { bcCertificate };

            foreach (var additional in options.AdditionalCertificates)
            {
                certificates.Add(new X509CertificateParser().ReadCertificate(additional.RawData));
            }

            var generator = new CmsSignedDataGenerator();

            generator.AddSignerInfoGenerator(signerInfoGenerator);
            generator.AddCertificates(CollectionUtilities.CreateStore(certificates));

            // the document is never handed to Bouncy Castle: the digest attribute below carries the digest the caller computed
            return generator.Generate(new CmsProcessableByteArray([]), encapsulate: false).GetEncoded("DER");
        }

        /// <inheritdoc />
        protected override byte[] GetSignatureValue(byte[] cms) =>
            new CmsSignedData(cms).GetSignerInfos().GetSigners().First().GetSignature();

        /// <inheritdoc />
        protected override byte[] AddSignatureTimestamp(byte[] cms, byte[] timestampToken)
        {
            var data = new CmsSignedData(cms);
            var signer = data.GetSignerInfos().GetSigners().First();

            var attributes = (signer.UnsignedAttributes ?? new Org.BouncyCastle.Asn1.Cms.AttributeTable(new Asn1EncodableVector()))
                .Add(new DerObjectIdentifier(AbstractPdfSignatureValidator.SignatureTimeStampOid), Asn1Object.FromByteArray(timestampToken));

            var updated = SignerInformation.ReplaceUnsignedAttributes(signer, attributes);

            return CmsSignedData.ReplaceSigners(data, new SignerInformationStore(updated)).GetEncoded("DER");
        }

        private static AsymmetricKeyParameter ImportKey(AsymmetricAlgorithm key)
        {
            // Export into a pinned, wiped-on-dispose buffer; CreateKey needs an exact-length array.
            for (var size = 4096; size <= 1 << 16; size *= 2)
            {
                using var scratch = SafeByteArray.Create(size);

                if (!key.TryExportPkcs8PrivateKey(scratch.Span, out var written))
                {
                    continue;
                }

                using var exact = SafeByteArray.Create(written);

                scratch.Span[..written].CopyTo(exact.Span);

                return PrivateKeyFactory.CreateKey((byte[])exact);
            }

            throw new CryptographicException("The private key is too large to export.");
        }

        private sealed class PdfSignedAttributeGenerator : CmsAttributeTableGenerator
        {
            private readonly byte[] _digest;
            private readonly byte[] _signingCertificateV2;

            public PdfSignedAttributeGenerator(byte[] digest, byte[] signingCertificateV2)
            {
                _digest = digest;
                _signingCertificateV2 = signingCertificateV2;
            }

            public Org.BouncyCastle.Asn1.Cms.AttributeTable GetAttributes(IDictionary<CmsAttributeTableParameter, object> parameters)
            {
                var contentType = (DerObjectIdentifier)parameters[CmsAttributeTableParameter.ContentType];
                var attributes = new Asn1EncodableVector
                {
                    new BcAttribute(CmsAttributes.ContentType, new DerSet(contentType)),
                    new BcAttribute(CmsAttributes.MessageDigest, new DerSet(new DerOctetString(_digest))),
                    new BcAttribute(
                        new DerObjectIdentifier(PdfSigningAttributes.SigningCertificateV2Oid),
                        new DerSet(Asn1Object.FromByteArray(_signingCertificateV2)))
                };

                return new Org.BouncyCastle.Asn1.Cms.AttributeTable(attributes);
            }
        }
    }
}
