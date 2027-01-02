using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DevOnBike.Heimdall.PdfSigning;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Operators.Utilities;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// The two places in which a signer names its digest algorithm. Neither is inside what the signature covers, and Bouncy
    /// Castle believes one and the platform the other: a signature over SHA-1 whose digest field says SHA-256 was valid, with
    /// no word about SHA-1. Each row of the matrix is a genuine signature of the key.
    /// </summary>
    public sealed class SignerAlgorithmsTests
    {
        private const string Md5 = "1.2.840.113549.2.5";
        private const string Md5WithRsa = "1.2.840.113549.1.1.4";
        private const string Sha1WithRsa = "1.2.840.113549.1.1.5";
        private const string Sha256WithRsa = "1.2.840.113549.1.1.11";
        private const string Sha512WithRsa = "1.2.840.113549.1.1.13";
        private const string EcdsaWithSha1 = "1.2.840.10045.4.1";
        private const string EcdsaWithSha256 = "1.2.840.10045.4.3.2";
        private const string TwoAlgorithms = "names two digest algorithms";

        private static readonly PdfValidationOptions WithWeakAlgorithms = new() { ValidateCertificateChain = false, AllowWeakAlgorithms = true };

        private static HashAlgorithmName Algorithm(string oid) => oid switch
        {
            Md5 or Md5WithRsa => HashAlgorithmName.MD5,
            CmsForge.Sha1Oid or Sha1WithRsa or EcdsaWithSha1 => HashAlgorithmName.SHA1,
            PdfSigningAttributes.Sha512Oid or Sha512WithRsa => HashAlgorithmName.SHA512,
            _ => HashAlgorithmName.SHA256
        };

        /// <summary>A signature whose value is made with the digest that <paramref name="signature"/> names, and whose digest attribute is made with <paramref name="attribute"/>.</summary>
        private static byte[] Sign(byte[] content, string digest, string signature, string attribute)
        {
            var certificate = signature.StartsWith("1.2.840.10045", StringComparison.Ordinal) ? TestCertificates.Ecdsa : TestCertificates.Rsa;

            byte[] Value(byte[] data)
            {
                using var ec = certificate.GetECDsaPrivateKey();
                using var rsa = certificate.GetRSAPrivateKey();

                return ec?.SignData(data, Algorithm(signature), DSASignatureFormat.Rfc3279DerSequence) ?? rsa!.SignData(data, Algorithm(signature), RSASignaturePadding.Pkcs1);
            }

            return new SignedDataForge(certificate)
            {
                DigestOid = digest,
                SignatureOid = signature,
                SignatureParameters = null,
                Sign = Value,
                Attributes = attribute is null
                    ? null
                    : [SignedDataForge.ContentTypeAttribute(), SignedDataForge.DigestAttribute(CryptographicOperations.HashData(Algorithm(attribute), content))]
            }.Create(content);
        }

        [Theory]
        [InlineData(PdfSigningAttributes.Sha256Oid, Sha1WithRsa)]
        [InlineData(PdfSigningAttributes.Sha256Oid, Md5WithRsa)]
        [InlineData(PdfSigningAttributes.Sha256Oid, EcdsaWithSha1)]
        [InlineData(PdfSigningAttributes.Sha256Oid, Sha512WithRsa)]
        [InlineData(PdfSigningAttributes.Sha512Oid, Sha256WithRsa)]
        [InlineData(PdfSigningAttributes.Sha512Oid, EcdsaWithSha256)]
        [InlineData(CmsForge.Sha1Oid, Sha256WithRsa)]
        public void ASignerWithTwoDigestAlgorithms_Should_BeRefused(string digest, string signature)
        {
            // the digest attribute of the one algorithm, of the other, and a signature over the content itself
            foreach (var attribute in new[] { digest, signature, null })
            {
                var pdf = PdfSignatures.Replace(content => Sign(content, digest, signature, attribute));

                foreach (var validator in PdfSignatures.Validators())
                foreach (var options in new[] { TestPdf.IntegrityOnly, WithWeakAlgorithms })
                {
                    var result = Assert.Single(validator.Validate(pdf, options));

                    Assert.False(result.IsValid);
                    Assert.False(result.IntegrityValid);
                    Assert.Contains($"The CMS signature {TwoAlgorithms}", Assert.Single(result.Errors), StringComparison.Ordinal);
                }
            }
        }

        [Theory]
        [InlineData(PdfSigningAttributes.Sha256Oid, Sha256WithRsa, true)]
        [InlineData(PdfSigningAttributes.Sha512Oid, Sha512WithRsa, true)]
        [InlineData(PdfSigningAttributes.Sha256Oid, EcdsaWithSha256, true)]
        [InlineData(CmsForge.Sha1Oid, Sha1WithRsa, false)]
        [InlineData(CmsForge.Sha1Oid, EcdsaWithSha1, false)]
        [InlineData(Sha1WithRsa, Sha1WithRsa, false)] // the name of the signature algorithm in the digest field: one algorithm too
        public void ASignerWithOneDigestAlgorithm_Should_BeJudgedByThePolicy(string digest, string signature, bool strong)
        {
            foreach (var attribute in new[] { digest, null })
            {
                if (attribute is null && digest == signature)
                {
                    continue; // for a signature over the content itself Bouncy Castle compares that name with the one inside the signature value
                }

                var pdf = PdfSignatures.Replace(content => Sign(content, digest, signature, attribute));

                foreach (var validator in PdfSignatures.Validators())
                {
                    var result = Assert.Single(validator.Validate(pdf, TestPdf.IntegrityOnly));

                    Assert.True(result.IntegrityValid, string.Join("; ", result.Errors));
                    Assert.Equal(strong, result.IsValid);
                    Assert.Equal(strong ? [] : ["The signature uses the weak digest algorithm SHA-1."], result.Errors);
                    Assert.True(Assert.Single(validator.Validate(pdf, WithWeakAlgorithms)).IsValid);
                }
            }
        }

        [Theory]
        [InlineData(CmsForge.Sha1Oid, "The timestamp token uses the weak digest algorithm SHA-1.")] // control: what the token is
        [InlineData(PdfSigningAttributes.Sha256Oid, $"The timestamp token {TwoAlgorithms}")]
        public void ATokenOverSha1_Should_BeRefused_WhateverItsDigestFieldSays(string field, string error)
        {
            using var authority = TestCertificates.CreateTimestampAuthority("CN=Authority");

            byte[] Token(byte[] signatureValue) => CmsForge.WithAlgorithms(
                CmsForge.TimestampToken(authority, signatureValue, PdfSigningAttributes.Sha256Oid, CmsForge.Sha1Oid, DateTimeOffset.UtcNow), field, Sha1WithRsa);

            byte[] Create(byte[] content, byte[] token) => new SignedDataForge(TestCertificates.Rsa)
            {
                Attributes = [SignedDataForge.ContentTypeAttribute(), SignedDataForge.DigestAttribute(SHA256.HashData(content))],
                UnsignedAttributes = token is null ? [] : [SignedDataForge.Attribute("1.2.840.113549.1.9.16.2.14", token)]
            }.Create(content);

            // PKCS #1 signatures have no random part, so the first structure has the signature value of the second one
            var pdf = PdfSignatures.Replace(content => Create(content, Token(EncodedSignatureValue(Create(content, null)))));

            foreach (var validator in PdfSignatures.Validators())
            {
                var result = Assert.Single(validator.Validate(pdf, TestPdf.IntegrityOnly));

                Assert.True(result.IntegrityValid);
                Assert.False(result.IsValid);
                Assert.False(result.Timestamp!.IsValid);
                Assert.StartsWith(error, result.Timestamp.Error, StringComparison.Ordinal);
                Assert.Equal(field == CmsForge.Sha1Oid, Assert.Single(validator.Validate(pdf, WithWeakAlgorithms)).IsValid);
            }
        }

        private static byte[] EncodedSignatureValue(byte[] cms) => AsnDecoder.ReadOctetString(EncodedSigner.Read(cms).Signature.Span, AsnEncodingRules.BER, out _);

        [Fact]
        public void ASignerWithTwoDigestAlgorithms_Should_NotReachALibrary()
        {
            // Bouncy Castle would digest the document with the slow algorithm of the second name
            var pdf = PdfSignatures.Replace(content => Sign(content, PdfSigningAttributes.Sha256Oid, Md5WithRsa, null));
            var validator = new CountingSignatureValidator();

            Assert.Single(validator.Validate(pdf, TestPdf.IntegrityOnly));
            Assert.Equal(0, validator.Checks);
        }

        // ------------------------------------------------------------ the table

        private static string Error(string digest, string signature, byte[] parameters = null) =>
            SignerAlgorithms.Error(new SignedDataForge(TestCertificates.Rsa) { DigestOid = digest, SignatureOid = signature, SignatureParameters = parameters, Sign = _ => [1] }.Create([1]), "It");

        /// <summary>
        /// Every signature algorithm for which Bouncy Castle knows a digest, found by a search of the arcs in which such names are.
        /// </summary>
        public static TheoryData<string, string> NamesOfBouncyCastle()
        {
            string[] arcs =
            [
                "1.2.840.113549.1.1.", "1.2.840.10045.4.", "1.2.840.10045.4.3.", "1.2.840.10040.4.", "2.16.840.1.101.3.4.3.", "0.4.0.127.0.7.1.1.4.1.", "0.4.0.127.0.7.2.2.2.2.",
                "1.3.14.3.2.", "1.3.36.3.3.1.", "1.3.36.3.3.2.", "1.3.6.1.5.5.7.6.", "1.2.156.10197.1."
            ];

            var rows = new TheoryData<string, string>();

            foreach (var oid in arcs.SelectMany(arc => Enumerable.Range(1, 600).Select(i => arc + i)))
            {
                if (oid == "1.2.840.113549.1.1.10" || PublicKeyBounds.IsMlDsaOrSlhDsa(oid) || Digest(oid) is not { } digest)
                {
                    continue;
                }

                rows.Add(oid, digest);
            }

            return rows;

            static string Digest(string oid)
            {
                try
                {
                    return DefaultDigestAlgorithmFinder.Instance.Find(new Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier(new DerObjectIdentifier(oid)))?.Algorithm.Id;
                }
                catch (Exception exception) when (exception is ArgumentException or KeyNotFoundException or InvalidOperationException)
                {
                    return null;
                }
            }
        }

        [Theory]
        [MemberData(nameof(NamesOfBouncyCastle))]
        public void TheTable_Should_NameTheDigestThatBouncyCastleTakes(string signature, string digest)
        {
            // the pre-hash forms of ML-DSA and SLH-DSA: PublicKeyBounds lets no such key through, so the table does not have them
            if (Error(digest, signature) is { } error)
            {
                Assert.Equal($"It names the signature algorithm {signature}, which is not verified.", error);
                Assert.Matches(@"^2\.16\.840\.1\.101\.3\.4\.3\.(3[2-9]|4[0-6])$", signature);

                return;
            }

            Assert.Contains(TwoAlgorithms, Error("1.2.3", signature), StringComparison.Ordinal);
        }

        [Fact]
        public void TheSearchForNames_Should_FindThem()
        {
            var names = NamesOfBouncyCastle().Select(x => (string)x[0]).ToList();

            Assert.Contains(Sha256WithRsa, names);
            Assert.Contains(EcdsaWithSha1, names);
            Assert.InRange(names.Count, 40, 100);
        }

        [Theory]
        [InlineData("1.2.840.113549.1.1.1")]
        [InlineData("2.5.8.1.1")]
        [InlineData("1.2.840.10045.2.1")]
        [InlineData("1.2.840.10040.4.1")]
        [InlineData("1.3.101.112")]
        [InlineData("1.3.101.113")]
        [InlineData("2.16.840.1.101.3.4.3.18")]
        [InlineData("2.16.840.1.101.3.4.3.31")]
        public void ASignatureAlgorithmWithoutADigest_Should_LeaveItToTheDigestField(string signature) => Assert.Null(Error("1.2.3", signature));

        [Theory]
        [InlineData("1.2.3.4")]
        [InlineData("1.2.643.7.1.1.3.2")] // GOST R 34.10, whose keys are not verified
        public void AnUnknownSignatureAlgorithm_Should_BeRefused(string signature) =>
            Assert.Equal($"It names the signature algorithm {signature}, which is not verified.", Error(PdfSigningAttributes.Sha256Oid, signature));

        [Theory]
        [InlineData(null, CmsForge.Sha1Oid)]                                          // the defaults of RFC 4055
        [InlineData("0500", CmsForge.Sha1Oid)]
        [InlineData("3000", CmsForge.Sha1Oid)]
        [InlineData("3005A203020120", CmsForge.Sha1Oid)]                              // the length of the salt only
        [InlineData("3011A00F300D06096086480165030402010500", PdfSigningAttributes.Sha256Oid)]
        [InlineData("3016A00F300D06096086480165030402030500A203020140", PdfSigningAttributes.Sha512Oid)]
        public void TheParametersOfPss_Should_NameTheDigest(string parameters, string digest)
        {
            var encoded = parameters is null ? null : Convert.FromHexString(parameters);

            Assert.Null(Error(digest, "1.2.840.113549.1.1.10", encoded));
            Assert.Contains(TwoAlgorithms, Error(PdfSigningAttributes.Sha384Oid, "1.2.840.113549.1.1.10", encoded), StringComparison.Ordinal);
        }

        [Theory]
        [InlineData("3022A00F300D06096086480165030402010500A00F300D06096086480165030402030500")] // the digest twice
        [InlineData("3016A203020120A00F300D06096086480165030402010500")]                         // behind the salt
        [InlineData("3003020101")]                                                               // a number
        [InlineData("3002A000")]                                                                 // no identifier in the field
        [InlineData("040101")]                                                                   // no sequence
        public void OtherParametersOfPss_Should_BeRefused(string parameters)
        {
            foreach (var digest in new[] { CmsForge.Sha1Oid, PdfSigningAttributes.Sha256Oid, PdfSigningAttributes.Sha512Oid })
            {
                Assert.NotNull(Error(digest, "1.2.840.113549.1.1.10", Convert.FromHexString(parameters)));
            }
        }

        [Fact]
        public void ASecondListOfSigners_Should_BeRefused()
        {
            // a library that keeps the last list verifies the signer of that one
            var cms = new SignedDataForge(TestCertificates.Rsa).Create([1]);
            var reader = new AsnReader(cms, AsnEncodingRules.BER).ReadSequence();
            var tag = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);

            reader.ReadObjectIdentifier();

            var parts = new List<byte[]>();

            for (var data = reader.ReadSequence(tag).ReadSequence(); data.HasData;)
            {
                parts.Add(data.ReadEncodedValue().ToArray());
            }

            byte[] Structure(IEnumerable<byte[]> elements)
            {
                var writer = new AsnWriter(AsnEncodingRules.BER);

                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(SignedDataForge.SignedDataOid);

                    using (writer.PushSequence(tag))
                    using (writer.PushSequence())
                    {
                        foreach (var element in elements)
                        {
                            writer.WriteEncodedValue(element);
                        }
                    }
                }

                return writer.Encode();
            }

            Assert.Null(SignerAlgorithms.Error(Structure(parts), "It"));
            Assert.Equal("It does not have exactly one signer that can be read.", SignerAlgorithms.Error(Structure([.. parts, parts[^1]]), "It"));
            Assert.Equal("It does not have exactly one signer that can be read.", SignerAlgorithms.Error(Structure([.. parts[..^1], [0x31, 0]]), "It"));
        }

        [Fact]
        public void ASecondSigner_Should_BeRefused()
        {
            var signer = EncodedSigner.Read(new SignedDataForge(TestCertificates.Rsa).Create([1]));
            var writer = new AsnWriter(AsnEncodingRules.BER);

            using (writer.PushSequence())
            {
                foreach (var part in new[] { signer.Version, signer.Identifier, signer.DigestAlgorithm, signer.SignatureAlgorithm, signer.Signature })
                {
                    writer.WriteEncodedValue(part.Span);
                }
            }

            byte[] With(params byte[][] more) => new SignedDataForge(TestCertificates.Rsa) { MoreSigners = more }.Create([1]);

            Assert.Null(SignerAlgorithms.Error(With(), "It"));
            Assert.Equal("It does not have exactly one signer that can be read.", SignerAlgorithms.Error(With(writer.Encode()), "It"));
        }

        [Fact]
        public void ALongIdentifier_Should_GiveAShortMessage()
        {
            var longest = "1.2." + string.Join('.', Enumerable.Repeat("340282366920938463463374607431768211455", 60));

            Assert.InRange(Error(PdfSigningAttributes.Sha256Oid, longest).Length, LibraryText.MaxLength, LibraryText.MaxLength + 100);
            Assert.InRange(Error(longest, Sha256WithRsa).Length, LibraryText.MaxLength, LibraryText.MaxLength + 200);
        }
    }
}
