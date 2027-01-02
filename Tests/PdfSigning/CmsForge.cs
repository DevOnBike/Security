using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Asn1.Ess;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tsp;
using Org.BouncyCastle.Utilities.Collections;
using Org.BouncyCastle.X509;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>Builds CMS signatures that no honest signer makes, for the hostile-input tests of the validators.</summary>
    internal static class CmsForge
    {
        /// <summary>
        /// A genuine detached RSA signature over <paramref name="content"/> made with the digest <paramref name="digestOid"/>.
        /// With <paramref name="aliasOid"/> the digest algorithm of the signer is then written under that other name; the
        /// field is outside what the signature covers, so the signature still verifies wherever the library that checks
        /// it reads the alias as the same digest.
        /// </summary>
        public static byte[] SignWithDigest(byte[] content, X509Certificate2 signer, string digestOid, string aliasOid = null)
        {
            var certificate = new X509CertificateParser().ReadCertificate(signer.RawData);

            using var rsa = signer.GetRSAPrivateKey()!;

            var key = PrivateKeyFactory.CreateKey(rsa.ExportPkcs8PrivateKey());
            var generator = new CmsSignedDataGenerator();

            generator.AddSigner(key, certificate, digestOid, new ContentTypeAndDigestOnly(), null);
            generator.AddCertificates(CollectionUtilities.CreateStore(new[] { certificate }));

            var encoded = generator.Generate(new CmsProcessableByteArray(content), false).GetEncoded("DER");

            if (aliasOid is null)
            {
                return encoded;
            }

            var info = ContentInfo.GetInstance(Asn1Object.FromByteArray(encoded));
            var data = SignedData.GetInstance(info.Content);
            var signerInfo = SignerInfo.GetInstance(data.SignerInfos[0]);
            var alias = new AlgorithmIdentifier(new DerObjectIdentifier(aliasOid), DerNull.Instance);

            var relabelled = new SignerInfo(signerInfo.SignerID, alias, signerInfo.SignedAttrs,
                signerInfo.SignatureAlgorithm, signerInfo.Signature, signerInfo.UnsignedAttrs);

            var rebuilt = new SignedData(new DerSet(alias), data.EncapContentInfo, data.Certificates, data.CRLs, new DerSet(relabelled));

            return new ContentInfo(CmsObjectIdentifiers.SignedData, rebuilt).GetEncoded("DER");
        }

        /// <summary>
        /// A genuine RFC 3161 token of <paramref name="authority"/> over <paramref name="signatureValue"/>, with the hash of
        /// the message imprint and the digest of the token's own signature chosen by the caller (SHA-1 or SHA-256).
        /// </summary>
        /// <remarks>
        /// With <paramref name="presentedCertificate"/> the token carries and names that certificate, and the key of
        /// <paramref name="authority"/> still signs: the token of somebody who chooses the key that the reader must check.
        /// </remarks>
        public static byte[] TimestampToken(X509Certificate2 authority, byte[] signatureValue, string imprintOid, string tokenDigestOid, DateTimeOffset time,
            byte[] presentedCertificate = null)
        {
            var certificate = new X509CertificateParser().ReadCertificate(presentedCertificate ?? authority.RawData);

            using var rsa = authority.GetRSAPrivateKey()!;

            var generator = new TimeStampTokenGenerator(PrivateKeyFactory.CreateKey(rsa.ExportPkcs8PrivateKey()), certificate, tokenDigestOid, "1.2.3.4.5.6");

            generator.SetCertificates(CollectionUtilities.CreateStore(new[] { certificate }));

            var imprint = imprintOid == Sha1Oid ? SHA1.HashData(signatureValue) : SHA256.HashData(signatureValue);
            var requests = new TimeStampRequestGenerator();

            requests.SetCertReq(true);

            var request = requests.Generate(imprintOid, imprint, BigInteger.ValueOf(12345));

            return generator.Generate(request, BigInteger.ValueOf(77), time.UtcDateTime).ToCmsSignedData().GetEncoded("DER");
        }

        /// <summary>
        /// The content of the genuine token <paramref name="token"/> (its TSTInfo), signed again by
        /// <paramref name="certificate"/> with the attributes a token needs. The generator of Bouncy Castle refuses a
        /// certificate that is not a time-stamping certificate; somebody who writes the structure by hand does not.
        /// </summary>
        /// <remarks>
        /// With <paramref name="protectedDigestOid"/> the signed attributes state that digest in the algorithm protection
        /// attribute (RFC 6211), and the signature is made with SHA-256: a token that Bouncy Castle refuses with an
        /// exception of its CMS code.
        /// </remarks>
        public static byte[] ReSignTimestampToken(byte[] token, X509Certificate2 certificate, string protectedDigestOid = null)
        {
            var content = new TimeStampToken(new CmsSignedData(token)).TimeStampInfo.GetEncoded();
            var bouncyCastle = new X509CertificateParser().ReadCertificate(certificate.RawData);

            using var rsa = certificate.GetRSAPrivateKey()!;

            var binding = new SigningCertificateV2(new EssCertIDv2(SHA256.HashData(certificate.RawData)));
            var attributes = new Org.BouncyCastle.Asn1.Cms.AttributeTable(new Asn1EncodableVector
            {
                new Org.BouncyCastle.Asn1.Cms.Attribute(Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers.IdAASigningCertificateV2, new DerSet(binding))
            });

            if (protectedDigestOid is not null)
            {
                var protection = new CmsAlgorithmProtection(
                    new AlgorithmIdentifier(new DerObjectIdentifier(protectedDigestOid), DerNull.Instance),
                    CmsAlgorithmProtection.Signature,
                    new AlgorithmIdentifier(Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers.RsaEncryption, DerNull.Instance));

                attributes = attributes.Add(CmsAttributes.CmsAlgorithmProtect, protection);
            }

            var generator = new CmsSignedDataGenerator();

            generator.AddSigner(PrivateKeyFactory.CreateKey(rsa.ExportPkcs8PrivateKey()), bouncyCastle, CmsSignedGenerator.DigestSha256,
                new DefaultSignedAttributeTableGenerator(attributes), null);
            generator.AddCertificates(CollectionUtilities.CreateStore(new[] { bouncyCastle }));

            return generator.Generate(new CmsProcessableByteArray(new DerObjectIdentifier("1.2.840.113549.1.9.16.1.4"), content), true).GetEncoded("DER");
        }

        /// <summary>
        /// A certificate with the names, the serial number and the validity of <paramref name="like"/> and with the public
        /// key <paramref name="subjectPublicKeyInfo"/>. Its signature is 256 zero bytes: a reader that looks at the key of a
        /// signer before it looks at a chain does not get that far.
        /// </summary>
        public static byte[] CertificateWithKey(X509Certificate2 like, byte[] subjectPublicKeyInfo, bool timestamping = false)
        {
            var real = new X509CertificateParser().ReadCertificate(like.RawData);
            var generator = new V3TbsCertificateGenerator();
            var algorithm = new AlgorithmIdentifier(Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers.Sha256WithRsaEncryption, DerNull.Instance);

            generator.SetSerialNumber(new DerInteger(real.SerialNumber));
            generator.SetIssuer(real.IssuerDN);
            generator.SetSubject(real.SubjectDN);
            generator.SetStartDate(new Org.BouncyCastle.Asn1.X509.Time(like.NotBefore.ToUniversalTime()));
            generator.SetEndDate(new Org.BouncyCastle.Asn1.X509.Time(like.NotAfter.ToUniversalTime()));
            generator.SetSignature(algorithm);
            generator.SetSubjectPublicKeyInfo(SubjectPublicKeyInfo.GetInstance(Asn1Object.FromByteArray(subjectPublicKeyInfo)));

            if (timestamping)
            {
                var extensions = new X509ExtensionsGenerator();

                extensions.AddExtension(X509Extensions.ExtendedKeyUsage, true, new ExtendedKeyUsage(KeyPurposeID.id_kp_timeStamping));
                generator.SetExtensions(extensions.Generate());
            }

            return new X509CertificateStructure(generator.GenerateTbsCertificate(), algorithm, new DerBitString(new byte[256])).GetDerEncoded();
        }

        /// <summary>The signature <paramref name="cms"/> with <paramref name="certificate"/> as the only certificate that it carries.</summary>
        public static byte[] WithCertificate(byte[] cms, byte[] certificate)
        {
            var data = SignedData.GetInstance(ContentInfo.GetInstance(Asn1Object.FromByteArray(cms)).Content);
            var rebuilt = new SignedData(data.DigestAlgorithms, data.EncapContentInfo, new DerSet(Asn1Object.FromByteArray(certificate)), data.CRLs, data.SignerInfos);

            return new ContentInfo(CmsObjectIdentifiers.SignedData, rebuilt).GetEncoded("DER");
        }

        /// <summary>
        /// A genuine detached RSA signature over <paramref name="content"/> whose signed <c>content-type</c> attribute is
        /// <paramref name="signedOid"/> and whose <c>eContentType</c> field, which is outside the signature, is
        /// <paramref name="fieldOid"/>.
        /// </summary>
        public static byte[] SignWithContentType(byte[] content, X509Certificate2 signer, string fieldOid, string signedOid)
        {
            var certificate = new X509CertificateParser().ReadCertificate(signer.RawData);

            using var rsa = signer.GetRSAPrivateKey()!;

            var generator = new CmsSignedDataGenerator();

            generator.AddSigner(PrivateKeyFactory.CreateKey(rsa.ExportPkcs8PrivateKey()), certificate, CmsSignedGenerator.DigestSha256);
            generator.AddCertificates(CollectionUtilities.CreateStore(new[] { certificate }));

            var cms = generator.Generate(new CmsProcessableByteArray(new DerObjectIdentifier(signedOid), content), false).GetEncoded("DER");
            var data = SignedData.GetInstance(ContentInfo.GetInstance(Asn1Object.FromByteArray(cms)).Content);
            var rebuilt = new SignedData(data.DigestAlgorithms, new ContentInfo(new DerObjectIdentifier(fieldOid), null), data.Certificates, data.CRLs, data.SignerInfos);

            return new ContentInfo(CmsObjectIdentifiers.SignedData, rebuilt).GetEncoded("DER");
        }

        /// <summary>
        /// A genuine RSA signature over <paramref name="carried"/> followed by <paramref name="content"/>, in a structure
        /// that carries <paramref name="carried"/> as its own content: what somebody has who holds a signature of the
        /// signer over a longer message that ends with the bytes of a document.
        /// </summary>
        public static byte[] SignWithCarriedContent(byte[] carried, byte[] content, X509Certificate2 signer)
        {
            var certificate = new X509CertificateParser().ReadCertificate(signer.RawData);

            using var rsa = signer.GetRSAPrivateKey()!;

            var generator = new CmsSignedDataGenerator();

            generator.AddSigner(PrivateKeyFactory.CreateKey(rsa.ExportPkcs8PrivateKey()), certificate, CmsSignedGenerator.DigestSha256);
            generator.AddCertificates(CollectionUtilities.CreateStore(new[] { certificate }));

            var cms = generator.Generate(new CmsProcessableByteArray([.. carried, .. content]), false).GetEncoded("DER");
            var data = SignedData.GetInstance(ContentInfo.GetInstance(Asn1Object.FromByteArray(cms)).Content);
            var rebuilt = new SignedData(data.DigestAlgorithms, new ContentInfo(CmsObjectIdentifiers.Data, new DerOctetString(carried)), data.Certificates,
                data.CRLs, data.SignerInfos);

            return new ContentInfo(CmsObjectIdentifiers.SignedData, rebuilt).GetEncoded("DER");
        }

        /// <summary>
        /// A genuine detached RSA signature over <paramref name="content"/> whose signed attributes hold a message digest
        /// and no <c>content-type</c> attribute.
        /// </summary>
        public static byte[] SignWithoutContentTypeAttribute(byte[] content, X509Certificate2 signer)
        {
            var certificate = new X509CertificateParser().ReadCertificate(signer.RawData);

            using var rsa = signer.GetRSAPrivateKey()!;

            var generator = new CmsSignedDataGenerator();

            generator.AddSigner(PrivateKeyFactory.CreateKey(rsa.ExportPkcs8PrivateKey()), certificate, CmsSignedGenerator.DigestSha256,
                new SignedAttributesWithoutContentType(), null);
            generator.AddCertificates(CollectionUtilities.CreateStore(new[] { certificate }));

            return generator.Generate(new CmsProcessableByteArray(content), false).GetEncoded("DER");
        }

        /// <summary>
        /// A genuine detached RSA signature over <paramref name="content"/> with one <c>signingCertificate</c> attribute
        /// among its signed attributes: version 2 or version 1, with <paramref name="certificateHash"/> as the hash of
        /// the certificate. <paramref name="hashOid"/> is the algorithm that version 2 states; without it the attribute
        /// states none, which means SHA-256. Without a hash the attribute is an empty sequence.
        /// </summary>
        public static byte[] SignWithSigningCertificate(byte[] content, X509Certificate2 signer, bool version2, byte[] certificateHash, string hashOid = null)
        {
            var certificate = new X509CertificateParser().ReadCertificate(signer.RawData);

            using var rsa = signer.GetRSAPrivateKey()!;

            var identifier = new Asn1EncodableVector();

            if (hashOid is not null)
            {
                identifier.Add(new DerSequence(new DerObjectIdentifier(hashOid)));
            }

            // SigningCertificate ::= SEQUENCE { certs SEQUENCE OF ESSCertID }, ESSCertID ::= SEQUENCE { [hashAlgorithm,] certHash }
            Asn1Encodable value = new DerSequence();

            if (certificateHash is not null)
            {
                identifier.Add(new DerOctetString(certificateHash));

                value = new DerSequence(new DerSequence(new DerSequence(identifier)));
            }

            var type = new DerObjectIdentifier(version2 ? "1.2.840.113549.1.9.16.2.47" : "1.2.840.113549.1.9.16.2.12");
            var generator = new CmsSignedDataGenerator();

            generator.AddSigner(PrivateKeyFactory.CreateKey(rsa.ExportPkcs8PrivateKey()), certificate, CmsSignedGenerator.DigestSha256,
                new SignedAttributesWithOneMore(type, value), null);
            generator.AddCertificates(CollectionUtilities.CreateStore(new[] { certificate }));

            return generator.Generate(new CmsProcessableByteArray(content), false).GetEncoded("DER");
        }

        /// <summary>
        /// The granted RFC 3161 answer <paramref name="response"/> with the token that <paramref name="change"/> makes
        /// of its token, and with its status as it was.
        /// </summary>
        public static byte[] WithToken(byte[] response, Func<byte[], byte[]> change)
        {
            var parts = Asn1Sequence.GetInstance(Asn1Object.FromByteArray(response));
            var token = change(parts[1].ToAsn1Object().GetEncoded("DER"));

            return new DerSequence(parts[0], Asn1Object.FromByteArray(token)).GetEncoded("DER");
        }

        /// <summary>
        /// The structure <paramref name="cms"/> with <paramref name="contentTypeOid"/> as the content type of its outer
        /// <c>ContentInfo</c>, where CMS signed data has <c>id-signedData</c>. Nothing that the signature covers changes.
        /// </summary>
        public static byte[] WithOuterContentType(byte[] cms, string contentTypeOid) =>
            new ContentInfo(new DerObjectIdentifier(contentTypeOid), ContentInfo.GetInstance(Asn1Object.FromByteArray(cms)).Content).GetEncoded("DER");

        /// <summary>
        /// The structure <paramref name="cms"/> with <paramref name="content"/> in the place of the content that it
        /// carries. Its signature no longer verifies: it is for a reader that looks at the structure before it verifies.
        /// </summary>
        public static byte[] WithContent(byte[] cms, byte[] content)
        {
            var data = SignedData.GetInstance(ContentInfo.GetInstance(Asn1Object.FromByteArray(cms)).Content);
            var rebuilt = new SignedData(data.DigestAlgorithms, new ContentInfo(data.EncapContentInfo.ContentType, new DerOctetString(content)),
                data.Certificates, data.CRLs, data.SignerInfos);

            return new ContentInfo(CmsObjectIdentifiers.SignedData, rebuilt).GetEncoded("DER");
        }

        /// <summary>A genuine detached SHA-256 signature over <paramref name="content"/> under a new DSA key of 1024 bits.</summary>
        public static byte[] SignWithDsa(byte[] content)
        {
            var random = new SecureRandom();
            var parameters = new DsaParametersGenerator();

            parameters.Init(1024, 80, random);

            var keys = new DsaKeyPairGenerator();

            keys.Init(new DsaKeyGenerationParameters(random, parameters.GenerateParameters()));

            var pair = keys.GenerateKeyPair();
            var self = SelfSigned("CN=DSA 1024", pair.Private, "SHA256withDSA", builder => builder.SetPublicKey(pair.Public));
            var generator = new CmsSignedDataGenerator();

            generator.AddSigner(pair.Private, self, CmsSignedGenerator.DigestSha256);
            generator.AddCertificates(CollectionUtilities.CreateStore(new[] { self }));

            return generator.Generate(new CmsProcessableByteArray(content), false).GetEncoded("DER");
        }

        /// <summary>
        /// A certificate whose RSA key of <paramref name="bits"/> bits is written under the id-RSASSA-PSS identifier, which
        /// <c>GetRSAPublicKey</c> of the platform does not read.
        /// </summary>
        public static X509Certificate2 CertificateWithPssKey(int bits)
        {
            var keys = new RsaKeyPairGenerator();

            keys.Init(new RsaKeyGenerationParameters(BigInteger.ValueOf(65537), new SecureRandom(), bits, 64));

            var pair = keys.GenerateKeyPair();
            var usual = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(pair.Public);
            var underPss = new SubjectPublicKeyInfo(new AlgorithmIdentifier(Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers.IdRsassaPss), usual.ParsePublicKey());
            var self = SelfSigned("CN=RSA under the PSS identifier", pair.Private, "SHA256withRSA", builder => builder.SetSubjectPublicKeyInfo(underPss));

            return X509CertificateLoader.LoadCertificate(self.GetEncoded());
        }

        private const string Sha1Oid = "1.3.14.3.2.26";

        private static Org.BouncyCastle.X509.X509Certificate SelfSigned(string subject, AsymmetricKeyParameter key, string algorithm,
            Action<X509V3CertificateGenerator> setPublicKey)
        {
            var builder = new X509V3CertificateGenerator();
            var name = new X509Name(subject);

            builder.SetSerialNumber(BigInteger.ValueOf(4711));
            builder.SetIssuerDN(name);
            builder.SetSubjectDN(name);
            builder.SetNotBefore(DateTime.UtcNow.AddDays(-1));
            builder.SetNotAfter(DateTime.UtcNow.AddDays(30));
            setPublicKey(builder);

            return builder.Generate(new Asn1SignatureFactory(algorithm, key, new SecureRandom()));
        }

        /// <summary>
        /// Only the two attributes CMS requires. The default generator adds CMSAlgorithmProtection, which repeats the
        /// digest algorithm inside the signed attributes; a forger leaves it out.
        /// </summary>
        private sealed class ContentTypeAndDigestOnly : CmsAttributeTableGenerator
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
}
