using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DevOnBike.Heimdall.PdfSigning;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// The two parts of a signature with signed attributes (RFC 5652, section 5.4): an attribute holds the digest of the document, and the
    /// signature is over the attributes. <see cref="SignedAttributes"/> compares the digest itself, because the platform takes
    /// the whole document only; each row is a structure for which one of the two parts is wrong.
    /// </summary>
    public sealed class SignedAttributesTests
    {
        private static readonly byte[] ContentType = SignedDataForge.ContentTypeAttribute();

        private static byte[] Digest(byte[] content) => SignedDataForge.DigestAttribute(SHA256.HashData(content));

        /// <summary>The answers of the Microsoft validator and of the Bouncy Castle validator.</summary>
        private static (bool Microsoft, bool BouncyCastle, string Error) Validate(Func<byte[], byte[]> create)
        {
            var pdf = PdfSignatures.Replace(create);
            var results = PdfSignatures.Validators().Select(x => Assert.Single(x.Validate(pdf, TestPdf.IntegrityOnly))).ToList();

            Assert.All(results, x => Assert.Equal(x.IsValid, x.IntegrityValid));

            return (results[0].IsValid, results[1].IsValid, string.Join("; ", results[0].Errors));
        }

        [Fact]
        public void AttributesInTheOrderOfDer_Should_BeValid() =>
            Assert.Equal((true, true, ""), Validate(content => new SignedDataForge(TestCertificates.Rsa) { Attributes = [ContentType, Digest(content)] }.Create(content)));

        [Fact]
        public void AttributesInAnotherOrder_Should_BeValid_WhenTheSignatureIsOverDer() =>
            Assert.Equal((true, true, ""), Validate(content => new SignedDataForge(TestCertificates.Rsa) { Attributes = [Digest(content), ContentType] }.Create(content)));

        // not what the standard says, but programs do it, and the platform accepts it; Bouncy Castle does not
        [Fact]
        public void AttributesInAnotherOrder_Should_BeValidForThePlatform_WhenTheSignatureIsOverThatOrder() =>
            Assert.Equal((true, false, ""), Validate(content => new SignedDataForge(TestCertificates.Rsa)
            {
                Attributes = [Digest(content), ContentType],
                SignsTheOrderOfTheStructure = true
            }.Create(content)));

        [Fact]
        public void TheDigestOfAnotherDocument_Should_BeRefused() =>
            Assert.Equal((false, false, "Signature check failed: The signed digest is not the digest of the document."),
                Validate(content => new SignedDataForge(TestCertificates.Rsa) { Attributes = [ContentType, Digest([1])] }.Create(content)));

        [Theory]
        [InlineData("none")]
        [InlineData("two")]
        [InlineData("two values")]
        [InlineData("no value")]
        public void AnythingButOneDigest_Should_BeRefused(string digests)
        {
            var answer = Validate(content => new SignedDataForge(TestCertificates.Rsa)
            {
                Attributes = digests switch
                {
                    "none" => [ContentType],
                    "two" => [ContentType, Digest(content), Digest(content)],
                    "two values" => [ContentType, SignedDataForge.DigestAttribute(SHA256.HashData(content), SHA256.HashData(content))],
                    _ => [ContentType, SignedDataForge.DigestAttribute()]
                }
            }.Create(content));

            Assert.Equal((false, false, "Signature check failed: The signed attributes do not hold exactly one digest."), answer);
        }

        [Fact]
        public void AttributesThatTheKeyDidNotSign_Should_BeRefused()
        {
            // the right digest, and a signature that the same key made over other attributes
            byte[] Create(byte[] content, string other)
            {
                using var key = TestCertificates.Rsa.GetRSAPrivateKey()!;

                var more = SignedDataForge.Attribute("1.2.3", [0x0C, 1, (byte)'a']);
                var signed = new SignedDataForge(TestCertificates.Rsa) { Attributes = [ContentType, Digest(content), more] }.Create(content);

                if (other == "a")
                {
                    return signed;
                }

                signed[signed.AsSpan().IndexOf(more) + more.Length - 1] = (byte)other[0];

                return signed;
            }

            Assert.Equal((true, true, ""), Validate(content => Create(content, "a"))); // control

            var (microsoft, bouncyCastle, error) = Validate(content => Create(content, "b"));

            Assert.False(microsoft);
            Assert.False(bouncyCastle);
            Assert.StartsWith("Signature check failed: ", error, StringComparison.Ordinal);
            Assert.DoesNotContain("digest", error, StringComparison.Ordinal);
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void ASignatureOverTheContentItself_Should_StillBeChecked(bool ecdsa)
        {
            static byte[] SignWithEcdsa(byte[] data)
            {
                using var key = TestCertificates.Ecdsa.GetECDsaPrivateKey()!;

                return key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
            }

            byte[] Create(byte[] content) => ecdsa
                ? new SignedDataForge(TestCertificates.Ecdsa) { SignatureOid = "1.2.840.10045.4.3.2", SignatureParameters = null, Sign = SignWithEcdsa }.Create(content)
                : new SignedDataForge(TestCertificates.Rsa).Create(content);

            Assert.Equal((true, true, ""), Validate(Create));

            var (microsoft, bouncyCastle, _) = Validate(content => Create([.. content, 1]));

            Assert.False(microsoft);
            Assert.False(bouncyCastle);
        }

        // Ed25519 signs the message and not its digest, so here the digest of the document is not enough. Only Bouncy Castle
        // verifies this algorithm in a CMS structure.
        [Fact]
        public void AnEd25519SignatureOverTheContentItself_Should_BeCheckedWithTheContent()
        {
            var key = new Ed25519PrivateKeyParameters(new SecureRandom());
            var publicKey = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(key.GeneratePublicKey()).GetDerEncoded();

            using var certificate = X509CertificateLoader.LoadCertificate(CmsForge.CertificateWithKey(TestCertificates.Rsa, publicKey));

            byte[] Sign(byte[] data)
            {
                var signer = new Ed25519Signer();

                signer.Init(true, key);
                signer.BlockUpdate(data, 0, data.Length);

                return signer.GenerateSignature();
            }

            byte[] Create(byte[] content) =>
                new SignedDataForge(certificate) { DigestOid = PdfSigningAttributes.Sha512Oid, SignatureOid = "1.3.101.112", SignatureParameters = null, Sign = Sign }.Create(content);

            Assert.True(Validate(Create).BouncyCastle);
            Assert.False(Validate(content => Create([.. content, 1])).BouncyCastle);
        }

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void ASignatureWithPssPadding_Should_BeChecked(bool signedAttributes)
        {
            // RSASSA-PSS-params: SHA-256, MGF1 with SHA-256, a salt of 32 bytes
            var parameters = Convert.FromHexString("3034A00F300D06096086480165030402010500A11C301A06092A864886F70D010108300D06096086480165030402010500A203020120");

            byte[] Sign(byte[] data)
            {
                using var key = TestCertificates.Rsa.GetRSAPrivateKey()!;

                return key.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            }

            byte[] Create(byte[] content, byte[] signedContent) => new SignedDataForge(TestCertificates.Rsa)
            {
                SignatureOid = "1.2.840.113549.1.1.10",
                SignatureParameters = parameters,
                Sign = Sign,
                Attributes = signedAttributes ? [ContentType, Digest(signedContent)] : null
            }.Create(signedContent);

            Assert.Equal((true, true, ""), Validate(content => Create(content, content)));
            Assert.False(Validate(content => Create(content, [.. content, 1])).Microsoft);
        }
    }
}
