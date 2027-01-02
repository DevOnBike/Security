using System.Security.Cryptography.X509Certificates;
using System.Text;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.PdfSigning;
using DevOnBike.Heimdall.PdfSigning.Abstractions;

namespace DevOnBike.Security.Tests.PdfSigning
{
    public sealed class PdfSignatureValidatorTests
    {
        private static readonly DateTimeOffset FixedTime = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

        /// <summary>Every signer paired with every validator: signatures must verify across stacks.</summary>
        public static TheoryData<IPdfSigner, IPdfSignatureValidator> Pairs()
        {
            var data = new TheoryData<IPdfSigner, IPdfSignatureValidator>();

            foreach (var signer in new IPdfSigner[] { new MicrosoftPdfSigner(), new BouncyCastlePdfSigner() })
            {
                foreach (var validator in new IPdfSignatureValidator[] { new MicrosoftPdfSignatureValidator(), new BouncyCastlePdfSignatureValidator() })
                {
                    data.Add(signer, validator);
                }
            }

            return data;
        }

        public static TheoryData<IPdfSignatureValidator> Validators() =>
            new() { new MicrosoftPdfSignatureValidator(), new BouncyCastlePdfSignatureValidator() };

        private static PdfSigningOptions Options(bool rsa = true) => new()
        {
            Certificate = rsa ? TestCertificates.Rsa : TestCertificates.Ecdsa,
            SigningTime = FixedTime,
            Reason = "Approved",
            Location = "Warsaw"
        };

        [Theory]
        [MemberData(nameof(Pairs))]
        public void Validate_Should_AcceptFreshSignature(IPdfSigner signer, IPdfSignatureValidator validator)
        {
            var signed = signer.Sign(TestPdf.Create(), Options());

            var result = Assert.Single(validator.Validate(signed, TestPdf.IntegrityOnly));

            Assert.True(result.IsValid);
            Assert.True(result.IntegrityValid);
            Assert.True(result.CoversWholeDocument);
            Assert.Empty(result.Errors);
            Assert.Equal("Signature1", result.FieldName);
            Assert.Equal("/adbe.pkcs7.detached", result.SubFilter);
            Assert.Equal("Approved", result.Reason);
            Assert.Equal("Warsaw", result.Location);
            Assert.Equal(TestCertificates.Rsa.GetNameInfo(X509NameType.SimpleName, false), result.SignerName);
            Assert.Equal(FixedTime, result.ClaimedSigningTime);
            Assert.Equal(TestCertificates.Rsa.Thumbprint, result.SignerCertificate.Thumbprint);
            Assert.Equal(signed.Length, result.SignedLength);
            Assert.Null(result.Timestamp);
            Assert.Null(result.CertificateChainValid);
        }

        [Theory]
        [MemberData(nameof(Pairs))]
        public void Validate_Should_AcceptEcdsaSignature(IPdfSigner signer, IPdfSignatureValidator validator)
        {
            var signed = signer.Sign(TestPdf.Create(), Options(rsa: false));

            var result = Assert.Single(validator.Validate(signed, TestPdf.IntegrityOnly));

            Assert.True(result.IsValid);
            Assert.Equal(TestCertificates.Ecdsa.Thumbprint, result.SignerCertificate.Thumbprint);
        }

        [Theory]
        [MemberData(nameof(Pairs))]
        public void Validate_Should_AcceptXrefStreamDocument(IPdfSigner signer, IPdfSignatureValidator validator)
        {
            var signed = signer.Sign(TestPdf.CreateWithXrefStream(), Options());

            Assert.True(Assert.Single(validator.Validate(signed, TestPdf.IntegrityOnly)).IsValid);
        }

        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_ReturnNothing_ForUnsignedDocument(IPdfSignatureValidator validator)
        {
            Assert.Empty(validator.Validate(TestPdf.Create()));
            Assert.Empty(validator.Validate(TestPdf.Create(catalogExtras: "/AcroForm << /Fields [] >>")));
        }

        [Theory]
        [MemberData(nameof(Pairs))]
        public void Validate_Should_DetectTamperedDocumentBytes(IPdfSigner signer, IPdfSignatureValidator validator)
        {
            var signed = signer.Sign(TestPdf.Create(), Options());

            signed[20] ^= 0xFF;

            var result = Assert.Single(validator.Validate(signed, TestPdf.IntegrityOnly));

            Assert.False(result.IntegrityValid);
            Assert.False(result.IsValid);
            Assert.NotEmpty(result.Errors);
        }

        [Theory]
        [MemberData(nameof(Pairs))]
        public void Validate_Should_DetectTamperedSignatureBytes(IPdfSigner signer, IPdfSignatureValidator validator)
        {
            var signed = signer.Sign(TestPdf.Create(), Options());
            var contents = Encoding.Latin1.GetString(signed).IndexOf("/Contents <", StringComparison.Ordinal) + "/Contents <".Length;

            // flip a digit inside the signature value, which ends the DER blob (RSA and ECDSA alike)
            var target = contents + 2 * (RealLength(signed, contents) - 40);

            signed[target] = signed[target] == (byte)'0' ? (byte)'1' : (byte)'0';

            var result = Assert.Single(validator.Validate(signed, TestPdf.IntegrityOnly));

            Assert.False(result.IntegrityValid);
            Assert.False(result.IsValid);
        }

        [Theory]
        [MemberData(nameof(Pairs))]
        public void Validate_Should_FlagBytesAppendedAfterSigning(IPdfSigner signer, IPdfSignatureValidator validator)
        {
            var signed = signer.Sign(TestPdf.Create(), Options());
            var extended = TestPdf.WithUpdatedPage(signed, "/Rotate 90");

            var result = Assert.Single(validator.Validate(extended, TestPdf.IntegrityOnly));

            Assert.True(result.IntegrityValid);   // what was signed is intact...
            Assert.False(result.IsValid);         // ...but nothing vouches for the revision appended after it
            Assert.False(result.CoversWholeDocument);
            Assert.Contains(result.Errors, e => e.Contains("after the last signature"));
            Assert.Equal(signed.Length, result.SignedLength);
        }

        [Theory]
        [MemberData(nameof(Pairs))]
        public void Validate_Should_ReportEverySignature_InFileOrder(IPdfSigner signer, IPdfSignatureValidator validator)
        {
            var twice = signer.Sign(signer.Sign(TestPdf.Create(), Options()), Options(rsa: false));

            var results = validator.Validate(twice, TestPdf.IntegrityOnly);

            Assert.Equal(2, results.Count);
            Assert.Equal(["Signature1", "Signature2"], results.Select(r => r.FieldName));
            Assert.All(results, r => Assert.True(r.IsValid));
            Assert.False(results[0].CoversWholeDocument);
            Assert.True(results[1].CoversWholeDocument);
            Assert.Equal(TestCertificates.Rsa.Thumbprint, results[0].SignerCertificate.Thumbprint);
            Assert.Equal(TestCertificates.Ecdsa.Thumbprint, results[1].SignerCertificate.Thumbprint);
        }

        [Theory]
        [MemberData(nameof(Pairs))]
        public void Validate_Should_CheckCertificateChain_AgainstTrustedCertificates(IPdfSigner signer, IPdfSignatureValidator validator)
        {
            var signed = signer.Sign(TestPdf.Create(), Options());

            var trusted = new X509Certificate2Collection(X509CertificateLoader.LoadCertificate(TestCertificates.Rsa.RawData));
            var withTrust = Assert.Single(validator.Validate(signed, new PdfValidationOptions { ValidateCertificateChain = true, TrustedCertificates = trusted }));

            Assert.True(withTrust.CertificateChainValid);
            Assert.True(withTrust.IsValid);

            var other = new X509Certificate2Collection(X509CertificateLoader.LoadCertificate(TestCertificates.Ecdsa.RawData));
            var wrongTrust = Assert.Single(validator.Validate(signed, new PdfValidationOptions { ValidateCertificateChain = true, TrustedCertificates = other }));

            Assert.False(wrongTrust.CertificateChainValid);
            Assert.True(wrongTrust.IntegrityValid); // the bytes are fine, the signer is not trusted
            Assert.False(wrongTrust.IsValid);
            Assert.Contains(wrongTrust.Errors, e => e.StartsWith("Certificate chain:", StringComparison.Ordinal));
        }

        [Theory]
        [MemberData(nameof(Pairs))]
        public void Validate_Should_RejectCertificateOutsideItsValidityPeriod(IPdfSigner signer, IPdfSignatureValidator validator)
        {
            var signed = signer.Sign(TestPdf.Create(), Options());
            var trusted = new X509Certificate2Collection(X509CertificateLoader.LoadCertificate(TestCertificates.Rsa.RawData));

            var result = Assert.Single(validator.Validate(signed, new PdfValidationOptions
            {
                ValidateCertificateChain = true,
                TrustedCertificates = trusted,
                VerificationTime = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero)
            }));

            Assert.False(result.CertificateChainValid);
        }

        [Theory]
        [MemberData(nameof(Pairs))]
        public void Validate_Should_RejectASelfSignedSigner_WithDefaultOptions(IPdfSigner signer, IPdfSignatureValidator validator)
        {
            // the bytes are intact, but anybody can make this certificate: by default that is not a valid signature
            var signed = signer.Sign(TestPdf.Create(), Options());
            var path = Path.Combine(Path.GetTempPath(), $"heimdall-default-{Guid.NewGuid():N}.pdf");

            try
            {
                File.WriteAllBytes(path, signed);

                var results = new[]
                {
                    Assert.Single(validator.Validate(signed)),
                    Assert.Single(validator.Validate(signed, new PdfValidationOptions())),
                    Assert.Single(validator.Validate(signed, new PdfValidationOptions { TrustedCertificates = null })),
                    Assert.Single(validator.Validate(new MemoryStream(signed))),
                    Assert.Single(validator.Validate(path))
                };

                Assert.All(results, result =>
                {
                    Assert.True(result.IntegrityValid);
                    Assert.False(result.CertificateChainValid);
                    Assert.False(result.IsValid);
                    Assert.Contains(result.Errors, e => e.StartsWith("Certificate chain:", StringComparison.Ordinal));
                });
            }
            finally
            {
                File.Delete(path);
            }
        }

        [Theory]
        [MemberData(nameof(Pairs))]
        public void Validate_Should_AcceptASelfSignedSigner_OnlyWhenTrustedOrWhenChainValidationIsOff(IPdfSigner signer, IPdfSignatureValidator validator)
        {
            var signed = signer.Sign(TestPdf.Create(), Options());
            var trusted = new X509Certificate2Collection(X509CertificateLoader.LoadCertificate(TestCertificates.Rsa.RawData));

            // chain validation stays on (the default); the caller names the certificate as a trust anchor
            var withTrust = Assert.Single(validator.Validate(signed, new PdfValidationOptions { TrustedCertificates = trusted }));

            Assert.True(withTrust.CertificateChainValid);
            Assert.True(withTrust.IsValid);

            // the caller asks for integrity only: no statement about the chain at all
            var integrityOnly = Assert.Single(validator.Validate(signed, new PdfValidationOptions { ValidateCertificateChain = false }));

            Assert.Null(integrityOnly.CertificateChainValid);
            Assert.True(integrityOnly.IsValid);
        }

        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_RejectUnsupportedSubFilter(IPdfSignatureValidator validator)
        {
            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), Options());
            var text = Encoding.Latin1.GetString(signed).Replace("/SubFilter /adbe.pkcs7.detached", "/SubFilter /adbe.pkcs7.sha1    ");

            var result = Assert.Single(validator.Validate(Encoding.Latin1.GetBytes(text), TestPdf.IntegrityOnly));

            Assert.False(result.IsValid);
            Assert.Contains(result.Errors, e => e.Contains("not supported", StringComparison.Ordinal));
        }

        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_RejectByteRangeThatMisses_TheContentsGap(IPdfSignatureValidator validator)
        {
            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), Options());
            var text = Encoding.Latin1.GetString(signed);
            var marker = text.IndexOf("/ByteRange [0 ", StringComparison.Ordinal) + "/ByteRange [0 ".Length;

            // move the start of the gap by one byte: the signature then no longer protects a consistent range
            var shifted = text[..marker] + (int.Parse(text.Substring(marker, 10)) + 1).ToString("D10") + text[(marker + 10)..];

            var result = Assert.Single(validator.Validate(Encoding.Latin1.GetBytes(shifted), TestPdf.IntegrityOnly));

            Assert.False(result.IsValid);
        }

        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_RejectInputThatIsNotAPdf(IPdfSignatureValidator validator)
        {
            Assert.Throws<MalformedPdfException>(() => validator.Validate("hello"u8.ToArray()));
            Assert.Throws<ArgumentNullException>(() => validator.Validate((byte[])null!));
        }

        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_ReadStreamsAndFiles(IPdfSignatureValidator validator)
        {
            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), Options());
            var path = Path.Combine(Path.GetTempPath(), $"heimdall-verify-{Guid.NewGuid():N}.pdf");

            try
            {
                File.WriteAllBytes(path, signed);

                Assert.True(Assert.Single(validator.Validate(path, TestPdf.IntegrityOnly)).IsValid);
                Assert.True(Assert.Single(validator.Validate(new MemoryStream(signed), TestPdf.IntegrityOnly)).IsValid);
            }
            finally
            {
                File.Delete(path);
            }
        }

        [Theory]
        [InlineData("D:20260102030405+00'00'", 2026, 1, 2, 3, 4, 5, 0)]
        [InlineData("D:20260102030405Z", 2026, 1, 2, 3, 4, 5, 0)]
        [InlineData("D:20260102030405-05'30'", 2026, 1, 2, 3, 4, 5, -330)]
        [InlineData("D:20260102030405+02'00", 2026, 1, 2, 3, 4, 5, 120)]
        [InlineData("D:20260102", 2026, 1, 2, 0, 0, 0, 0)]
        public void ParseDate_Should_ReadPdfDates(string text, int year, int month, int day, int hour, int minute, int second, int offsetMinutes)
        {
            var expected = new DateTimeOffset(year, month, day, hour, minute, second, TimeSpan.FromMinutes(offsetMinutes));

            Assert.Equal(expected, AbstractPdfSignatureValidator.ParseDate(text));
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("yesterday")]
        [InlineData("D:20261302")]
        public void ParseDate_Should_ReturnNull_ForMalformedDates(string text)
        {
            Assert.Null(AbstractPdfSignatureValidator.ParseDate(text));
        }

        [Fact]
        public void Validators_Compare_ShouldWork()
        {
            var signed = new BouncyCastlePdfSigner().Sign(new MicrosoftPdfSigner().Sign(TestPdf.Create(), Options()), Options(rsa: false));
            var microsoft = new MicrosoftPdfSignatureValidator().Validate(signed, TestPdf.IntegrityOnly);
            var bouncyCastle = new BouncyCastlePdfSignatureValidator().Validate(signed, TestPdf.IntegrityOnly);

            Assert.Equal(microsoft.Count, bouncyCastle.Count);

            for (var i = 0; i < microsoft.Count; i++)
            {
                Assert.Equal(microsoft[i].FieldName, bouncyCastle[i].FieldName);
                Assert.Equal(microsoft[i].IsValid, bouncyCastle[i].IsValid);
                Assert.Equal(microsoft[i].CoversWholeDocument, bouncyCastle[i].CoversWholeDocument);
                Assert.Equal(microsoft[i].SignedLength, bouncyCastle[i].SignedLength);
                Assert.Equal(microsoft[i].ClaimedSigningTime, bouncyCastle[i].ClaimedSigningTime);
                Assert.Equal(microsoft[i].SignerCertificate.Thumbprint, bouncyCastle[i].SignerCertificate.Thumbprint);
            }
        }

        /// <summary>Byte length of the DER value inside the zero-padded <c>/Contents</c> hex string that starts at <paramref name="hexStart"/>.</summary>
        private static int RealLength(byte[] pdf, int hexStart)
        {
            var hex = Encoding.ASCII.GetString(pdf, hexStart, 16384 * 2);
            var bytes = Convert.FromHexString(hex);

            System.Formats.Asn1.AsnDecoder.ReadEncodedValue(bytes, System.Formats.Asn1.AsnEncodingRules.BER, out _, out _, out var length);

            return length;
        }
    }
}
