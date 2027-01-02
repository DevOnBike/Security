using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// PDF signature validator whose CMS and RFC 3161 checks are done by the platform
    /// (<see cref="SignedCms"/>, <see cref="Rfc3161TimestampToken"/>).
    /// Gives the same verdicts as <see cref="BouncyCastlePdfSignatureValidator"/>.
    /// </summary>
    public sealed class MicrosoftPdfSignatureValidator : AbstractPdfSignatureValidator
    {
        private protected override CmsCheck CheckDetachedSignature(byte[] content, byte[] cms)
        {
            var signed = new SignedCms(new ContentInfo(content), detached: true);

            signed.Decode(cms);

            if (signed.SignerInfos.Count != 1)
            {
                return new CmsCheck { Error = $"Expected exactly one signer, found {signed.SignerInfos.Count}." };
            }

            var signer = signed.SignerInfos[0];
            var certificates = new X509Certificate2Collection(signed.Certificates);

            var common = new CmsCheck
            {
                Signer = signer.Certificate,
                Certificates = certificates,
                DigestAlgorithmOid = signer.DigestAlgorithm.Value,
                SigningCertificateV2 = FindAttribute(signer.SignedAttributes, "1.2.840.113549.1.9.16.2.47"),
                SigningCertificateV1 = FindAttribute(signer.SignedAttributes, "1.2.840.113549.1.9.16.2.12")
            };

            // The platform does not spend much on a large key, but one file must have one answer from both validators,
            // so the bound of the Bouncy Castle class is applied here at the same place.
            if (common.Signer is not null && PublicKeyBounds.Error(common.Signer, "The signer's") is { } unfit)
            {
                return new CmsCheck { Signer = common.Signer, Certificates = certificates, Error = unfit };
            }

            try
            {
                signer.CheckSignature(verifySignatureOnly: true);
            }
            catch (CryptographicException exception)
            {
                return new CmsCheck
                {
                    Signer = common.Signer,
                    Certificates = certificates,
                    DigestAlgorithmOid = common.DigestAlgorithmOid,
                    Error = $"Signature check failed: {exception.Message}"
                };
            }

            return new CmsCheck
            {
                SignatureValid = true,
                Signer = common.Signer,
                Certificates = certificates,
                DigestAlgorithmOid = common.DigestAlgorithmOid,
                SigningCertificateV2 = common.SigningCertificateV2,
                SigningCertificateV1 = common.SigningCertificateV1,
                Timestamp = CheckTimestamp(signer),
                SignedContentTypeOids = SignedContentTypes(signer.SignedAttributes),
                HasSignedAttributes = signer.SignedAttributes.Count > 0
            };
        }

        private static List<string> SignedContentTypes(CryptographicAttributeObjectCollection attributes)
        {
            var found = new List<string>();

            foreach (var attribute in attributes)
            {
                if (attribute.Oid.Value != ContentTypeAttributeOid)
                {
                    continue;
                }

                if (attribute.Values.Count == 0)
                {
                    found.Add(null);
                }

                foreach (var value in attribute.Values)
                {
                    found.Add(ReadObjectIdentifier(value.RawData));
                }
            }

            return found;
        }

        private static TimestampCheck CheckTimestamp(SignerInfo signer)
        {
            var raw = FindAttribute(signer.UnsignedAttributes, SignatureTimeStampOid);

            if (raw is null)
            {
                return null;
            }

            // The same bound as in the Bouncy Castle class, so that one file has one answer. It comes before TryDecode:
            // that call verifies the signature of the token already.
            if (PublicKeyBounds.ErrorOfTheSignerOf(raw, "The timestamp authority's", out var named, out var carried, out var stated) is { } unfit)
            {
                return new TimestampCheck { Time = stated, Certificate = named, Certificates = carried, Error = unfit };
            }

            if (!Rfc3161TimestampToken.TryDecode(raw, out var token, out _))
            {
                return new TimestampCheck { Error = "The timestamp token is not a valid RFC 3161 TimeStampToken." };
            }

            var tokenCms = token.AsSignedCms();
            var certificates = new X509Certificate2Collection(tokenCms.Certificates);

            try
            {
                var valid = token.VerifySignatureForSignerInfo(signer, out var authority);

                return new TimestampCheck
                {
                    Time = token.TokenInfo.Timestamp,
                    Valid = valid,
                    Error = valid ? null : "The timestamp does not cover this signature or its own signature is invalid.",
                    Certificate = authority,
                    Certificates = certificates,
                    DigestAlgorithmOid = tokenCms.SignerInfos.Count == 1 ? tokenCms.SignerInfos[0].DigestAlgorithm.Value : null,
                    ImprintAlgorithmOid = token.TokenInfo.HashAlgorithmId.Value
                };
            }
            catch (CryptographicException exception)
            {
                return new TimestampCheck
                {
                    Time = token.TokenInfo.Timestamp,
                    Error = exception.Message,
                    Certificates = certificates
                };
            }
        }

        private static byte[] FindAttribute(CryptographicAttributeObjectCollection attributes, string oid)
        {
            foreach (var attribute in attributes)
            {
                if (attribute.Oid.Value == oid && attribute.Values.Count > 0)
                {
                    return attribute.Values[0].RawData;
                }
            }

            return null;
        }
    }
}
