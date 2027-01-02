using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Cms;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// The signed attributes that the generator of Bouncy Castle writes, without the <c>content-type</c> attribute,
    /// which CMS requires: the signature of somebody who writes the structure by hand.
    /// </summary>
    internal sealed class SignedAttributesWithoutContentType : CmsAttributeTableGenerator
    {
        private readonly DefaultSignedAttributeTableGenerator _inner = new();

        public AttributeTable GetAttributes(IDictionary<CmsAttributeTableParameter, object> parameters) =>
            _inner.GetAttributes(parameters).Remove(CmsAttributes.ContentType);
    }
}
