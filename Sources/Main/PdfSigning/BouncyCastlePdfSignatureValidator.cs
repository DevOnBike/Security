using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Tsp;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// PDF signature validator whose CMS and RFC 3161 checks are done by Bouncy Castle.
    /// Made to give the same verdicts as <see cref="MicrosoftPdfSignatureValidator"/>: the policy and the checks before a
    /// library gets a structure are shared. One difference is known: signed attributes that were signed in another order than that of DER
    /// are valid for the platform only.
    /// </summary>
    public sealed class BouncyCastlePdfSignatureValidator : AbstractPdfSignatureValidator
    {
        private protected override CmsCheck CheckDetachedSignature(SignedContent content, byte[] cms)
        {
            var data = new CmsSignedData(cms);
            var signers = data.GetSignerInfos().GetSigners().ToList();

            if (signers.Count != 1)
            {
                return new CmsCheck { Error = $"Expected exactly one signer, found {signers.Count}." };
            }

            var signer = signers[0];
            var certificates = new X509Certificate2Collection();

            foreach (var certificate in data.GetCertificates().EnumerateMatches(null))
            {
                certificates.Add(ToCertificate(certificate));
            }

            var bcSigner = data.GetCertificates().EnumerateMatches(signer.SignerID).FirstOrDefault();

            if (bcSigner is null)
            {
                return new CmsCheck { Certificates = certificates, Error = "The signer certificate is not embedded in the signature." };
            }

            var signerCertificate = ToCertificate(bcSigner);

            try
            {
                return CheckSigner(content, data, signer, bcSigner, signerCertificate, certificates);
            }
            catch
            {
                // a limit refused the document, so nobody gets the certificates
                Dispose(signerCertificate, certificates);

                throw;
            }
        }

        private static CmsCheck CheckSigner(
            SignedContent content, CmsSignedData data, SignerInformation signer, Org.BouncyCastle.X509.X509Certificate bcSigner,
            X509Certificate2 signerCertificate, X509Certificate2Collection certificates)
        {
            // Before Bouncy Castle gets the key: it checks a key with arithmetic before it checks a signature, and the
            // sender of the document chose this key.
            if (PublicKeyBounds.Error(signerCertificate, "The signer's") is { } unfit)
            {
                return new CmsCheck { Signer = signerCertificate, Certificates = certificates, Error = unfit };
            }

            content.Document.CountKey(signerCertificate);
            bcSigner = WithCheckedKey(content.Document, bcSigner);

            var v2 = FindAttribute(signer.SignedAttributes, "1.2.840.113549.1.9.16.2.47");
            var v1 = FindAttribute(signer.SignedAttributes, "1.2.840.113549.1.9.16.2.12");

            bool valid;
            string? error = null;

            try
            {
                // public key only: no certificate validity-period check, the chain step decides trust
                valid = WithContent(content, data, signer).Verify(bcSigner.GetPublicKey());
            }
            catch (CmsException exception)
            {
                valid = false;
                error = $"Signature check failed: {LibraryText.Of(exception)}";
            }

            if (!valid)
            {
                return new CmsCheck
                {
                    Signer = signerCertificate,
                    Certificates = certificates,
                    Error = error ?? "Signature check failed."
                };
            }

            return new CmsCheck
            {
                SignatureValid = true,
                Signer = signerCertificate,
                Certificates = certificates,
                DigestAlgorithmOid = signer.DigestAlgorithmID.Algorithm.Id,
                SigningCertificateV2 = v2,
                SigningCertificateV1 = v1,
                Timestamp = CheckTimestamp(signer, content.Document),
                SignedContentTypeOids = SignedContentTypes(signer.SignedAttributes),
                HasSignedAttributes = signer.SignedAttributes is not null
            };
        }

        /// <summary>
        /// The signer <paramref name="signer"/> of <paramref name="data"/> with the content that its signature is over. Where the
        /// signature is over signed attributes, as nearly all are, Bouncy Castle needs the digest of the content only, and
        /// that is shared between the signatures of a document. The digest is made with the algorithm of the digest field.
        /// Bouncy Castle would take the one that the signature algorithm names; <see cref="SignerAlgorithms"/> has refused a
        /// signer for which the two are not the same.
        /// </summary>
        private static SignerInformation WithContent(SignedContent content, CmsSignedData data, SignerInformation signer)
        {
            var algorithm = signer.DigestAlgorithmID.Algorithm.Id;
            var digest = signer.SignedAttributes is null ? null : content.Digest(algorithm);

            var complete = digest is null
                ? new CmsSignedData(new CmsProcessableByteArray(content.Copy(algorithm)), data.ContentInfo)
                : new CmsSignedData(new Dictionary<string, byte[]> { [algorithm] = digest }, data.ContentInfo);

            return complete.GetSignerInfos().GetSigners().Single();
        }

        /// <summary>
        /// <paramref name="certificate"/>, or the equal certificate of an earlier signature of this document: the object keeps its
        /// key, and Bouncy Castle checks an RSA key with arithmetic each time that it decodes one.
        /// </summary>
        private static Org.BouncyCastle.X509.X509Certificate WithCheckedKey(SignedDocument document, Org.BouncyCastle.X509.X509Certificate certificate)
        {
            if (document.BouncyCastleCertificates.TryGetValue(certificate, out var known))
            {
                return known;
            }

            document.BouncyCastleCertificates.Add(certificate);

            return certificate;
        }

        private static List<string?> SignedContentTypes(Org.BouncyCastle.Asn1.Cms.AttributeTable? attributes)
        {
            var found = new List<string?>();

            if (attributes is null)
            {
                return found;
            }

            foreach (var entry in attributes.GetAll(new DerObjectIdentifier(ContentTypeAttributeOid)))
            {
                var attribute = Org.BouncyCastle.Asn1.Cms.Attribute.GetInstance(entry);

                if (attribute.AttrValues.Count == 0)
                {
                    found.Add(null);
                }

                foreach (var value in attribute.AttrValues)
                {
                    found.Add(ReadObjectIdentifier(value.ToAsn1Object().GetEncoded()));
                }
            }

            return found;
        }

        private static TimestampCheck? CheckTimestamp(SignerInformation signer, SignedDocument document)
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

            TimeStampToken token;
            CmsSignedData tokenData;

            try
            {
                tokenData = new CmsSignedData(raw);
                token = new TimeStampToken(tokenData);
            }
            catch (Exception exception) when (exception is CmsException or TspException or IOException or ArgumentException)
            {
                return new TimestampCheck { Error = "The timestamp token is not a valid RFC 3161 TimeStampToken." };
            }

            var time = TimeOf(token);
            var certificates = new X509Certificate2Collection();

            foreach (var certificate in tokenData.GetCertificates().EnumerateMatches(null))
            {
                certificates.Add(ToCertificate(certificate));
            }

            var bcAuthority = tokenData.GetCertificates().EnumerateMatches(token.SignerID).FirstOrDefault();

            if (bcAuthority is null)
            {
                return new TimestampCheck { Time = time, Certificates = certificates, Error = "The timestamp authority certificate is not embedded in the token." };
            }

            var authority = ToCertificate(bcAuthority);

            try
            {
                return CheckAuthority(signer, document, token, tokenData, bcAuthority, authority, certificates);
            }
            catch
            {
                Dispose(authority, certificates);

                throw;
            }
        }

        private static TimestampCheck CheckAuthority(
            SignerInformation signer, SignedDocument document, TimeStampToken token, CmsSignedData tokenData, Org.BouncyCastle.X509.X509Certificate bcAuthority,
            X509Certificate2 authority, X509Certificate2Collection certificates)
        {
            var time = TimeOf(token);

            // as for the signer: the key of the authority is in the token, so the sender chose it
            if (PublicKeyBounds.Error(authority, "The timestamp authority's") is { } unfit)
            {
                return new TimestampCheck { Time = time, Certificate = authority, Certificates = certificates, Error = unfit };
            }

            document.CountKey(authority);
            bcAuthority = WithCheckedKey(document, bcAuthority);

            try
            {
                token.Validate(bcAuthority);
            }
            catch (Exception exception) when (exception is TspException or CmsException or ArgumentException)
            {
                // ArgumentException: an RSA key that is not one (its modulus has a small factor). It makes the token invalid, and
                // not the signature that it stamps
                return new TimestampCheck { Time = time, Certificate = authority, Certificates = certificates, Error = LibraryText.Of(exception) };
            }

            // the imprint must be the digest of exactly this signature's value
            var imprintAlgorithm = HashByOid(token.TimeStampInfo.MessageImprintAlgOid);

            if (imprintAlgorithm is null)
            {
                return new TimestampCheck
                {
                    Time = time, Certificate = authority, Certificates = certificates,
                    Error = $"The timestamp uses the unsupported hash {token.TimeStampInfo.MessageImprintAlgOid}."
                };
            }

            var expected = HashData(imprintAlgorithm.Value, signer.GetSignature());
            var matches = CryptographicOperations.FixedTimeEquals(expected, token.TimeStampInfo.GetMessageImprintDigest());

            return new TimestampCheck
            {
                Time = time,
                Valid = matches,
                Certificate = authority,
                Certificates = certificates,
                Error = matches ? null : "The timestamp's message imprint does not match this signature.",
                DigestAlgorithmOid = tokenData.GetSignerInfos().GetSigners().FirstOrDefault()?.DigestAlgorithmID.Algorithm.Id,
                ImprintAlgorithmOid = token.TimeStampInfo.MessageImprintAlgOid
            };
        }

        private static DateTimeOffset TimeOf(TimeStampToken token) => new(DateTime.SpecifyKind(token.TimeStampInfo.GenTime, DateTimeKind.Utc));

        private static void Dispose(X509Certificate2 certificate, X509Certificate2Collection others)
        {
            certificate.Dispose();

            foreach (var other in others)
            {
                other.Dispose();
            }
        }

        private static HashAlgorithmName? HashByOid(string oid) => oid switch
        {
            PdfSigningAttributes.Sha256Oid => HashAlgorithmName.SHA256,
            PdfSigningAttributes.Sha384Oid => HashAlgorithmName.SHA384,
            PdfSigningAttributes.Sha512Oid => HashAlgorithmName.SHA512,
            _ => null
        };

        private static byte[] HashData(HashAlgorithmName algorithm, byte[] data)
        {
            if (algorithm == HashAlgorithmName.SHA384)
            {
                return SHA384.HashData(data);
            }

            return algorithm == HashAlgorithmName.SHA512 ? SHA512.HashData(data) : SHA256.HashData(data);
        }

        private static byte[]? FindAttribute(Org.BouncyCastle.Asn1.Cms.AttributeTable? attributes, string oid)
        {
            var attribute = attributes?[new DerObjectIdentifier(oid)];

            return attribute is { AttrValues.Count: > 0 } ? attribute.AttrValues[0].ToAsn1Object().GetEncoded() : null;
        }

        private static X509Certificate2 ToCertificate(Org.BouncyCastle.X509.X509Certificate certificate) =>
            X509CertificateLoader.LoadCertificate(certificate.GetEncoded());
    }
}
