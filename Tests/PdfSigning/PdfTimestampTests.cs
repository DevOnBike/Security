using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using DevOnBike.Heimdall.PdfSigning;
using DevOnBike.Heimdall.PdfSigning.Abstractions;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>PAdES-B-T: RFC 3161 signature timestamps through an in-process authority.</summary>
    public sealed partial class PdfTimestampTests
    {
        private const string TimestampAttribute = "1.2.840.113549.1.9.16.2.14";
        private static readonly Uri Authority = new("https://tsa.example.test/tsr");

        public static TheoryData<IPdfSigner, bool, IPdfSignatureValidator> Combinations()
        {
            var data = new TheoryData<IPdfSigner, bool, IPdfSignatureValidator>();

            foreach (var signer in new IPdfSigner[] { new MicrosoftPdfSigner(), new BouncyCastlePdfSigner() })
            {
                foreach (var bouncyCastleClient in new[] { false, true })
                {
                    foreach (var validator in new IPdfSignatureValidator[] { new MicrosoftPdfSignatureValidator(), new BouncyCastlePdfSignatureValidator() })
                    {
                        data.Add(signer, bouncyCastleClient, validator);
                    }
                }
            }

            return data;
        }

        public static TheoryData<bool> Clients() => new() { false, true };

        public static TheoryData<IPdfSignatureValidator> Validators() =>
            new() { new MicrosoftPdfSignatureValidator(), new BouncyCastlePdfSignatureValidator() };

        private static ITimestampClient CreateClient(bool bouncyCastle, FakeTimestampAuthority authority, string policy = null) => bouncyCastle
            ? new BouncyCastleTimestampClient(Authority, authority.CreateClient()) { PolicyOid = policy }
            : new MicrosoftTimestampClient(Authority, authority.CreateClient()) { PolicyOid = policy };

        private static PdfSigningOptions Options(ITimestampClient client = null, PdfSignatureFormat format = PdfSignatureFormat.Pkcs7Detached) => new()
        {
            Certificate = TestCertificates.Rsa,
            SigningTime = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero),
            TimestampClient = client,
            Format = format
        };

        private static FakeTimestampAuthority NewAuthority() => new();

        [Theory]
        [MemberData(nameof(Combinations))]
        public void Sign_Should_EmbedValidTimestamp(IPdfSigner signer, bool bouncyCastleClient, IPdfSignatureValidator validator)
        {
            var authority = NewAuthority();

            var signed = signer.Sign(TestPdf.Create(), Options(CreateClient(bouncyCastleClient, authority)));

            var result = Assert.Single(validator.Validate(signed, TestPdf.IntegrityOnly));

            Assert.True(result.IsValid, string.Join("; ", result.Errors));
            Assert.NotNull(result.Timestamp);
            Assert.True(result.Timestamp.IsValid);
            Assert.Equal(authority.Time, result.Timestamp.Time);
            Assert.Equal(authority.Certificate.Thumbprint, result.Timestamp.Certificate.Thumbprint);
            Assert.Null(result.Timestamp.CertificateChainValid);

            // the authority was asked to stamp exactly the digest of this signature's value
            var request = Assert.Single(authority.Requests);

            Assert.Equal("2.16.840.1.101.3.4.2.1", request.MessageImprintAlgOid);
            Assert.True(request.CertReq);
            Assert.Equal(SHA256.HashData(ReadSignatureValue(signed)), request.GetMessageImprintDigest());
        }

        [Theory]
        [MemberData(nameof(Combinations))]
        public void Sign_Should_StoreTokenAsUnsignedAttribute_AndKeepOriginalBytes(IPdfSigner signer, bool bouncyCastleClient, IPdfSignatureValidator _)
        {
            var authority = NewAuthority();
            var original = TestPdf.Create();

            var signed = signer.Sign(original, Options(CreateClient(bouncyCastleClient, authority)));

            Assert.Equal(original, signed[..original.Length]);

            var cms = DecodeContents(signed);

            // the token rides in the (unsigned) attributes, so the signed attributes stay as without a timestamp
            Assert.Single(cms.SignerInfos[0].UnsignedAttributes);
            Assert.Equal(TimestampAttribute, cms.SignerInfos[0].UnsignedAttributes[0].Oid.Value);
        }

        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_CheckTimestampAuthorityChain(IPdfSignatureValidator validator)
        {
            var authority = NewAuthority();
            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), Options(CreateClient(false, authority)));

            var signerRoot = X509CertificateLoader.LoadCertificate(TestCertificates.Rsa.RawData);
            var tsaRoot = X509CertificateLoader.LoadCertificate(authority.Certificate.RawData);

            var trustedBoth = Assert.Single(validator.Validate(signed, new PdfValidationOptions
            {
                ValidateCertificateChain = true,
                TrustedCertificates = new X509Certificate2Collection { signerRoot, tsaRoot }
            }));

            Assert.True(trustedBoth.IsValid, string.Join("; ", trustedBoth.Errors));
            Assert.True(trustedBoth.CertificateChainValid);
            Assert.True(trustedBoth.Timestamp.CertificateChainValid);

            var signerOnly = Assert.Single(validator.Validate(signed, new PdfValidationOptions
            {
                ValidateCertificateChain = true,
                TrustedCertificates = new X509Certificate2Collection { signerRoot }
            }));

            Assert.True(signerOnly.CertificateChainValid);
            Assert.False(signerOnly.Timestamp.CertificateChainValid);
            Assert.False(signerOnly.Timestamp.IsValid);
            Assert.False(signerOnly.IsValid);
        }

        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_RejectTimestampTakenFromAnotherSignature(IPdfSignatureValidator validator)
        {
            var authority = NewAuthority();
            var options = Options(CreateClient(false, authority));

            var victim = new MicrosoftPdfSigner().Sign(TestPdf.Create(), options);
            var donor = new MicrosoftPdfSigner().Sign(TestPdf.Create("/Rotate 90"), options);

            var forged = ReplaceTimestamp(victim, donor);

            var result = Assert.Single(validator.Validate(forged, TestPdf.IntegrityOnly));

            Assert.True(result.IntegrityValid);          // the signature itself is untouched
            Assert.NotNull(result.Timestamp);
            Assert.False(result.Timestamp.IsValid);      // but the token stamps a different signature
            Assert.False(result.IsValid);
        }

        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_ReturnNoTimestamp_ForUnstampedSignature(IPdfSignatureValidator validator)
        {
            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), Options());

            Assert.Null(Assert.Single(validator.Validate(signed, TestPdf.IntegrityOnly)).Timestamp);
        }

        [Theory]
        [MemberData(nameof(Clients))]
        public void Client_Should_SendTheRequestedPolicyAndImprint(bool bouncyCastle)
        {
            var authority = NewAuthority();
            var client = CreateClient(bouncyCastle, authority, "1.2.3.4.5.6");
            var imprint = SHA384.HashData("document"u8);

            var token = client.GetTimestampToken(imprint, HashAlgorithmName.SHA384);

            var request = Assert.Single(authority.Requests);

            Assert.Equal("2.16.840.1.101.3.4.2.2", request.MessageImprintAlgOid);
            Assert.Equal(imprint, request.GetMessageImprintDigest());
            Assert.Equal("1.2.3.4.5.6", request.ReqPolicy);
            Assert.True(request.CertReq);
            Assert.NotNull(request.Nonce);
            Assert.True(Rfc3161TimestampToken.TryDecode(token, out _, out var consumed));
            Assert.Equal(token.Length, consumed);
        }

        [Theory]
        [MemberData(nameof(Clients))]
        public async Task Client_Should_WorkAsynchronously(bool bouncyCastle)
        {
            var authority = NewAuthority();
            var client = CreateClient(bouncyCastle, authority);

            var token = await client.GetTimestampTokenAsync(SHA256.HashData("x"u8), HashAlgorithmName.SHA256);

            Assert.True(Rfc3161TimestampToken.TryDecode(token, out var decoded, out _));
            Assert.Equal(authority.Time, decoded!.TokenInfo.Timestamp);
        }

        [Theory]
        [InlineData(false, FakeTimestampAuthority.Behavior.Reject)]
        [InlineData(true, FakeTimestampAuthority.Behavior.Reject)]
        [InlineData(false, FakeTimestampAuthority.Behavior.Garbage)]
        [InlineData(true, FakeTimestampAuthority.Behavior.Garbage)]
        [InlineData(false, FakeTimestampAuthority.Behavior.WrongNonce)]
        [InlineData(true, FakeTimestampAuthority.Behavior.WrongNonce)]
        public void Client_Should_RejectInvalidAnswers(bool bouncyCastle, FakeTimestampAuthority.Behavior behavior)
        {
            var authority = NewAuthority();

            authority.Mode = behavior;

            var client = CreateClient(bouncyCastle, authority);

            Assert.ThrowsAny<CryptographicException>(() => client.GetTimestampToken(SHA256.HashData("x"u8), HashAlgorithmName.SHA256));
        }

        [Theory]
        [MemberData(nameof(Clients))]
        public async Task Client_Should_SurfaceServerErrors(bool bouncyCastle)
        {
            var authority = NewAuthority();

            authority.Mode = FakeTimestampAuthority.Behavior.ServerError;

            var client = CreateClient(bouncyCastle, authority);

            Assert.Throws<HttpRequestException>(() => client.GetTimestampToken(SHA256.HashData("x"u8), HashAlgorithmName.SHA256));
            await Assert.ThrowsAsync<HttpRequestException>(() => client.GetTimestampTokenAsync(SHA256.HashData("x"u8), HashAlgorithmName.SHA256));
        }

        [Fact]
        public void Client_Should_ValidateArguments()
        {
            var authority = NewAuthority();
            var client = CreateClient(false, authority);

            Assert.Throws<ArgumentException>(() => new MicrosoftTimestampClient(new Uri("ftp://tsa.example.test/")));
            Assert.Throws<ArgumentException>(() => new BouncyCastleTimestampClient(new Uri("/relative", UriKind.Relative)));
            Assert.Throws<ArgumentException>(() => client.GetTimestampToken(new byte[10], HashAlgorithmName.SHA256));
            Assert.Throws<ArgumentException>(() => client.GetTimestampToken(new byte[20], HashAlgorithmName.SHA1));
            Assert.Throws<ArgumentNullException>(() => client.GetTimestampToken(null!, HashAlgorithmName.SHA256));
        }

        [Theory]
        [MemberData(nameof(Combinations))]
        public async Task SignAsync_Should_EmbedValidTimestamp(IPdfSigner signer, bool bouncyCastleClient, IPdfSignatureValidator validator)
        {
            var authority = NewAuthority();

            var signed = await signer.SignAsync(TestPdf.Create(), Options(CreateClient(bouncyCastleClient, authority)));

            var result = Assert.Single(validator.Validate(signed, TestPdf.IntegrityOnly));

            Assert.True(result.IsValid, string.Join("; ", result.Errors));
            Assert.True(result.Timestamp!.IsValid);
        }

        [Theory]
        [MemberData(nameof(Combinations))]
        public void Sign_Should_WriteCadesSubFilter_WhenRequested(IPdfSigner signer, bool bouncyCastleClient, IPdfSignatureValidator validator)
        {
            var authority = NewAuthority();

            var signed = signer.Sign(TestPdf.Create(), Options(CreateClient(bouncyCastleClient, authority), PdfSignatureFormat.CadesDetached));

            var result = Assert.Single(validator.Validate(signed, TestPdf.IntegrityOnly));

            Assert.Equal("/ETSI.CAdES.detached", result.SubFilter);
            Assert.True(result.IsValid, string.Join("; ", result.Errors));
            Assert.True(result.Timestamp!.IsValid);
        }

        [Theory]
        [MemberData(nameof(Validators))]
        public void Sign_Should_StampEachSignatureOfAMultiSignedDocument(IPdfSignatureValidator validator)
        {
            var authority = NewAuthority();
            var options = Options(CreateClient(true, authority));

            var signed = new BouncyCastlePdfSigner().Sign(new MicrosoftPdfSigner().Sign(TestPdf.Create(), options), options);

            var results = validator.Validate(signed, TestPdf.IntegrityOnly);

            Assert.Equal(2, results.Count);
            Assert.All(results, r => Assert.True(r.IsValid && r.Timestamp!.IsValid));
            Assert.Equal(2, authority.Requests.Count);
        }

        [Theory]
        [MemberData(nameof(Clients))]
        public void Sign_Should_PropagateAuthorityFailure_AndNeverReturnAnUnstampedDocument(bool bouncyCastle)
        {
            var authority = NewAuthority();

            authority.Mode = FakeTimestampAuthority.Behavior.Reject;

            Assert.ThrowsAny<CryptographicException>(() =>
                new MicrosoftPdfSigner().Sign(TestPdf.Create(), Options(CreateClient(bouncyCastle, authority))));
        }

        [Theory]
        [MemberData(nameof(Clients))]
        public void Sign_Should_ThrowWhenStampedSignatureDoesNotFit(bool bouncyCastle)
        {
            var authority = NewAuthority();
            var extra = new X509Certificate2Collection();

            for (var i = 0; i < 5; i++)
            {
                extra.Add(TestCertificates.CreateEcdsa($"CN=Extra {i}"));
            }

            var options = new PdfSigningOptions
            {
                Certificate = TestCertificates.Rsa,
                AdditionalCertificates = extra,
                TimestampClient = CreateClient(bouncyCastle, authority),
                SignatureSize = PdfSigningOptions.MinSignatureSize
            };

            Assert.Throws<InvalidOperationException>(() => new MicrosoftPdfSigner().Sign(TestPdf.Create(), options));
        }

        /// <summary>Decodes the CMS in the first signature's <c>/Contents</c>.</summary>
        private static SignedCms DecodeContents(byte[] pdf)
        {
            var match = ByteRangeRegex().Match(Encoding.Latin1.GetString(pdf));
            var first = int.Parse(match.Groups[1].Value);
            var secondStart = int.Parse(match.Groups[2].Value);
            var padded = Convert.FromHexString(Encoding.ASCII.GetString(pdf, first + 1, secondStart - first - 2));

            AsnDecoder.ReadEncodedValue(padded, AsnEncodingRules.BER, out _, out _, out var length);

            var cms = new SignedCms();

            cms.Decode(padded[..length]);

            return cms;
        }

        private static byte[] ReadSignatureValue(byte[] pdf) => DecodeContents(pdf).SignerInfos[0].GetSignature();

        /// <summary>Puts the timestamp token of <paramref name="donor"/> into the signature of <paramref name="victim"/>.</summary>
        private static byte[] ReplaceTimestamp(byte[] victim, byte[] donor)
        {
            var forged = DecodeContents(victim);
            var stolen = DecodeContents(donor).SignerInfos[0].UnsignedAttributes[0].Values[0];
            var signer = forged.SignerInfos[0];

            signer.RemoveUnsignedAttribute(signer.UnsignedAttributes[0].Values[0]);
            signer.AddUnsignedAttribute(new AsnEncodedData(new Oid(TimestampAttribute), stolen.RawData));

            var hex = Convert.ToHexString(forged.Encode());
            var match = ByteRangeRegex().Match(Encoding.Latin1.GetString(victim));
            var first = int.Parse(match.Groups[1].Value);
            var secondStart = int.Parse(match.Groups[2].Value);
            var room = secondStart - first - 2;

            Assert.True(hex.Length <= room);

            var result = (byte[])victim.Clone();

            Encoding.ASCII.GetBytes(hex.PadRight(room, '0'), 0, room, result, first + 1);

            return result;
        }

        [GeneratedRegex(@"/ByteRange \[0 (\d+) (\d+) (\d+)\]")]
        private static partial Regex ByteRangeRegex();
    }
}
