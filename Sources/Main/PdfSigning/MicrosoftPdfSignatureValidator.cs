using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// PDF signature validator whose CMS and RFC 3161 checks are done by the platform
    /// (<see cref="SignedCms"/>, <see cref="Rfc3161TimestampToken"/>).
    /// Made to give the same verdicts as <see cref="BouncyCastlePdfSignatureValidator"/>, which names the one known difference.
    /// </summary>
    public sealed class MicrosoftPdfSignatureValidator : AbstractPdfSignatureValidator
    {
        private protected override CmsCheck CheckDetachedSignature(SignedContent content, byte[] cms)
        {
            var signed = new SignedCms(new ContentInfo([]), detached: true);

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

            if (common.Signer is not null)
            {
                content.Document.CountKey(common.Signer);
            }

            if (SignatureError(content, cms, signer) is { } error)
            {
                return new CmsCheck
                {
                    Signer = common.Signer,
                    Certificates = certificates,
                    DigestAlgorithmOid = common.DigestAlgorithmOid,
                    Error = $"Signature check failed: {error}"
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
                Timestamp = CheckTimestamp(signer, content.Document),
                SignedContentTypeOids = SignedContentTypes(signer.SignedAttributes),
                HasSignedAttributes = signer.SignedAttributes.Count > 0
            };
        }

        /// <summary>
        /// The reason why the signature value of <paramref name="signer"/> is not valid; null when it is. The digest of the
        /// document is shared between its signatures where the signature is over signed attributes, as nearly all are.
        /// </summary>
        private static string? SignatureError(SignedContent content, byte[] cms, SignerInfo signer)
        {
            if (signer.Certificate is { } certificate && signer.SignedAttributes.Count > 0 && content.Digest(signer.DigestAlgorithm.Value) is { } digest)
            {
                return SignedAttributes.Error(cms, certificate, digest);
            }

            var withContent = new SignedCms(new ContentInfo(content.Copy(signer.DigestAlgorithm.Value)), detached: true);

            try
            {
                withContent.Decode(cms);
                withContent.SignerInfos[0].CheckSignature(verifySignatureOnly: true);

                return null;
            }
            catch (CryptographicException exception)
            {
                return LibraryText.Of(exception);
            }
        }

        private static List<string?> SignedContentTypes(CryptographicAttributeObjectCollection attributes)
        {
            var found = new List<string?>();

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

        private static TimestampCheck? CheckTimestamp(SignerInfo signer, SignedDocument document)
        {
            var raw = FindAttribute(signer.UnsignedAttributes, SignatureTimeStampOid);

            if (raw is null)
            {
                return null;
            }

            if (StructureError(raw, "The timestamp token", document) is { } refused)
            {
                return new TimestampCheck { Error = refused };
            }

            // The same bound as in the Bouncy Castle class, so that one file has one answer. It comes before TryDecode:
            // that call verifies the signature of the token already.
            if (PublicKeyBounds.UnfitSignerOf(raw, "The timestamp authority's", document.CountKey) is { } unfit)
            {
                return new TimestampCheck { Time = unfit.Time, Certificate = unfit.Certificate, Certificates = unfit.Certificates, Error = unfit.Error };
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
                    Error = LibraryText.Of(exception),
                    Certificates = certificates
                };
            }
        }

        private static byte[]? FindAttribute(CryptographicAttributeObjectCollection attributes, string oid)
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
