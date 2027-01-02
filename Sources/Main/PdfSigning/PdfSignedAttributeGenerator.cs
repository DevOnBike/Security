using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Cms;
using BcAttribute = Org.BouncyCastle.Asn1.Cms.Attribute;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// The signed attributes of a signature that Bouncy Castle makes: the content type, the digest of the document that the
    /// signer computed itself, and <c>signingCertificateV2</c>. There is no signing time on purpose.
    /// </summary>
    internal sealed class PdfSignedAttributeGenerator : CmsAttributeTableGenerator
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
