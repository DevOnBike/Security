using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Cms;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// Only the two attributes CMS requires. The default generator adds CMSAlgorithmProtection, which repeats the
    /// digest algorithm inside the signed attributes; a forger leaves it out.
    /// </summary>
    internal sealed class ContentTypeAndDigestOnly : CmsAttributeTableGenerator
    {
        public Org.BouncyCastle.Asn1.Cms.AttributeTable GetAttributes(IDictionary<CmsAttributeTableParameter, object> parameters) =>
            new(new Asn1EncodableVector
            {
                new Org.BouncyCastle.Asn1.Cms.Attribute(CmsAttributes.ContentType,
                    new DerSet((DerObjectIdentifier)parameters[CmsAttributeTableParameter.ContentType])),
                new Org.BouncyCastle.Asn1.Cms.Attribute(CmsAttributes.MessageDigest,
                    new DerSet(new DerOctetString((byte[])parameters[CmsAttributeTableParameter.Digest])))
            });
    }
}
