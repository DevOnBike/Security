using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Cms;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// The signed attributes that the generator of Bouncy Castle writes, and one attribute more that the caller
    /// chooses: the signature of somebody who writes a <c>signingCertificate</c> attribute of their own.
    /// </summary>
    internal sealed class SignedAttributesWithOneMore(DerObjectIdentifier type, Asn1Encodable value) : CmsAttributeTableGenerator
    {
        private readonly DefaultSignedAttributeTableGenerator _inner = new();

        public Org.BouncyCastle.Asn1.Cms.AttributeTable GetAttributes(IDictionary<CmsAttributeTableParameter, object> parameters) =>
            _inner.GetAttributes(parameters).Add(type, value);
    }
}
