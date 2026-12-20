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
    public sealed partial class PdfSignerTests
    {
        private const string SigningCertificateV2 = "1.2.840.113549.1.9.16.2.47";
        private const string SigningTime = "1.2.840.113549.1.9.5";
        private const string MessageDigest = "1.2.840.113549.1.9.4";

        private static readonly DateTimeOffset FixedTime = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

        public static TheoryData<IPdfSigner> Signers() => new() { new MicrosoftPdfSigner(), new BouncyCastlePdfSigner() };

        public static TheoryData<IPdfSigner, bool> SignersWithCertificates()
        {
            var data = new TheoryData<IPdfSigner, bool>();

            foreach (var signer in new IPdfSigner[] { new MicrosoftPdfSigner(), new BouncyCastlePdfSigner() })
            {
                data.Add(signer, true);
                data.Add(signer, false);
            }

            return data;
        }

        private static PdfSigningOptions Options(bool rsa = true, HashAlgorithmName? hash = null) => new()
        {
            Certificate = rsa ? TestCertificates.Rsa : TestCertificates.Ecdsa,
            HashAlgorithm = hash ?? HashAlgorithmName.SHA256,
            SigningTime = FixedTime,
            Reason = "Approved",
            Location = "Warsaw"
        };

        [Theory]
        [MemberData(nameof(SignersWithCertificates))]
        public void Sign_Should_ProduceVerifiableDetachedSignature(IPdfSigner signer, bool rsa)
        {
            var original = TestPdf.Create();

            var signed = signer.Sign(original, Options(rsa));

            var cms = VerifySignature(signed);

            Assert.Single(cms.SignerInfos);
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_KeepOriginalBytesAsPrefix(IPdfSigner signer)
        {
            var original = TestPdf.Create();

            var signed = signer.Sign(original, Options());

            Assert.True(signed.Length > original.Length);
            Assert.Equal(original, signed[..original.Length]);
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_EmitValidIncrementalUpdate(IPdfSigner signer)
        {
            var original = TestPdf.Create();

            var signed = signer.Sign(original, Options());
            var structure = PdfStructureFor(signed);

            Assert.Equal(7, structure.Size);

            var catalog = structure.ReadObject(structure.Root);
            var page = structure.ReadObject(new(3, 0));
            var signature = structure.ReadObject(new(5, 0));
            var widget = structure.ReadObject(new(6, 0));

            Assert.True(catalog.Dictionary.Contains("/AcroForm"));
            Assert.True(page.Dictionary.Contains("/Annots"));
            Assert.True(signature.Dictionary.Contains("/ByteRange"));
            Assert.True(widget.Dictionary.Contains("/FT"));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_CoverEverythingExceptContents(IPdfSigner signer)
        {
            var signed = signer.Sign(TestPdf.Create(), Options());

            var (first, secondStart, secondLength) = ReadByteRange(signed);

            Assert.Equal((byte)'<', signed[first]);
            Assert.Equal((byte)'>', signed[secondStart - 1]);
            Assert.Equal(signed.Length, secondStart + secondLength);
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_FailVerification_WhenSignedBytesAreTampered(IPdfSigner signer)
        {
            var signed = signer.Sign(TestPdf.Create(), Options());

            signed[20] ^= 0xFF;

            Assert.ThrowsAny<CryptographicException>(() => VerifySignature(signed));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_IncludeSigningCertificateV2_AndNoSigningTime(IPdfSigner signer)
        {
            var signed = signer.Sign(TestPdf.Create(), Options());

            var attributes = VerifySignature(signed).SignerInfos[0].SignedAttributes.Cast<CryptographicAttributeObject>()
                .Select(attribute => attribute.Oid.Value)
                .ToList();

            Assert.Contains(SigningCertificateV2, attributes);
            Assert.Contains(MessageDigest, attributes);
            Assert.DoesNotContain(SigningTime, attributes);
            Assert.Single(attributes, SigningCertificateV2);
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_BindSignatureToTheSigningCertificate(IPdfSigner signer)
        {
            var signed = signer.Sign(TestPdf.Create(), Options());

            var signerInfo = VerifySignature(signed).SignerInfos[0];

            Assert.Equal(TestCertificates.Rsa.Thumbprint, signerInfo.Certificate!.Thumbprint);
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_SupportSha384AndSha512(IPdfSigner signer)
        {
            foreach (var hash in new[] { HashAlgorithmName.SHA384, HashAlgorithmName.SHA512 })
            {
                var signed = signer.Sign(TestPdf.Create(), Options(hash: hash));

                var info = VerifySignature(signed).SignerInfos[0];

                Assert.Equal(PdfSigningAttributesOid(hash), info.DigestAlgorithm.Value);
            }
        }

        [Fact]
        public void Implementations_Compare_ShouldWork()
        {
            var original = TestPdf.Create();
            var options = Options();

            var microsoft = new MicrosoftPdfSigner().Sign(original, options);
            var bouncyCastle = new BouncyCastlePdfSigner().Sign(original, options);

            VerifySignature(microsoft);
            VerifySignature(bouncyCastle);

            // identical document structure: only the /Contents hex string may differ
            var (firstA, secondStartA, _) = ReadByteRange(microsoft);
            var (firstB, secondStartB, _) = ReadByteRange(bouncyCastle);

            Assert.Equal(firstA, firstB);
            Assert.Equal(secondStartA, secondStartB);
            Assert.Equal(microsoft.Length, bouncyCastle.Length);
            Assert.Equal(microsoft[..firstA], bouncyCastle[..firstB]);
            Assert.Equal(microsoft[secondStartA..], bouncyCastle[secondStartB..]);
        }

        [Fact]
        public void Sign_Should_GiveSameResult_ForBytesStreamsAndFiles()
        {
            var signer = new MicrosoftPdfSigner();
            var original = TestPdf.Create();
            var options = Options();
            var expected = signer.Sign(original, options);

            using var output = new MemoryStream();

            signer.Sign(new MemoryStream(original), output, options);

            Assert.Equal(expected, output.ToArray());

            var directory = Directory.CreateTempSubdirectory("heimdall-pdf-");

            try
            {
                var input = Path.Combine(directory.FullName, "in.pdf");
                var result = Path.Combine(directory.FullName, "out.pdf");

                File.WriteAllBytes(input, original);
                signer.Sign(input, result, options);

                Assert.Equal(expected, File.ReadAllBytes(result));
            }
            finally
            {
                directory.Delete(recursive: true);
            }
        }

        [Fact]
        public async Task SignAsync_Should_GiveSameResultAsSync()
        {
            var signer = new MicrosoftPdfSigner();
            var original = TestPdf.Create();
            var options = Options();

            using var output = new MemoryStream();

            await signer.SignAsync(new MemoryStream(original), output, options);

            Assert.Equal(signer.Sign(original, options), output.ToArray());

            var directory = Directory.CreateTempSubdirectory("heimdall-pdf-");

            try
            {
                var path = Path.Combine(directory.FullName, "doc.pdf");

                await File.WriteAllBytesAsync(path, original);
                await signer.SignAsync(path, path, options); // in place

                VerifySignature(await File.ReadAllBytesAsync(path));
            }
            finally
            {
                directory.Delete(recursive: true);
            }
        }

        [Fact]
        public void SignInPlace_Should_LeaveOriginalUntouched_WhenInputIsInvalid()
        {
            var directory = Directory.CreateTempSubdirectory("heimdall-pdf-");

            try
            {
                var path = Path.Combine(directory.FullName, "broken.pdf");
                var content = "not a pdf"u8.ToArray();

                File.WriteAllBytes(path, content);

                Assert.Throws<FormatException>(() => new MicrosoftPdfSigner().Sign(path, path, Options()));

                Assert.Equal(content, File.ReadAllBytes(path));
                Assert.Single(Directory.GetFileSystemEntries(directory.FullName));
            }
            finally
            {
                directory.Delete(recursive: true);
            }
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_HandleTextThatNeedsEscaping(IPdfSigner signer)
        {
            var options = new PdfSigningOptions
            {
                Certificate = TestCertificates.Rsa,
                SigningTime = FixedTime,
                Reason = "Zatwierdzam dokument \u2014 \u017c\u00f3\u0142\u0107",
                Location = "Biuro (pok\u00f3j 5) \\ A",
                ContactInfo = "plain (balanced) \\text",
                Name = "Jan Kowalski",
                FieldName = "Podpis (1)"
            };

            var signed = signer.Sign(TestPdf.Create(), options);

            VerifySignature(signed);
            Assert.NotNull(PdfStructureFor(signed).ReadObject(new(5, 0)));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_FollowPrevChain_AndAppendToInlineAnnots(IPdfSigner signer)
        {
            var original = TestPdf.WithUpdatedPage(TestPdf.Create(), "/Annots [ ]");

            var signed = signer.Sign(original, Options());

            VerifySignature(signed);

            var structure = PdfStructureFor(signed);
            var page = structure.ReadObject(new(3, 0));

            Assert.True(page.Dictionary.TryGet("/Annots", out var annots));
            Assert.Contains("6 0 R", structure.Text(annots.ValueStart, annots.ValueEnd));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_PreserveExistingAnnotations(IPdfSigner signer)
        {
            var original = TestPdf.Create(pageExtras: "/Annots [4 0 R]");

            var signed = signer.Sign(original, Options());

            var structure = PdfStructureFor(signed);

            Assert.True(structure.ReadObject(new(3, 0)).Dictionary.TryGet("/Annots", out var annots));

            var text = structure.Text(annots.ValueStart, annots.ValueEnd);

            Assert.Contains("4 0 R", text);
            Assert.Contains("6 0 R", text);
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_RejectSecondSignature(IPdfSigner signer)
        {
            var signed = signer.Sign(TestPdf.Create(), Options());

            Assert.Throws<NotSupportedException>(() => signer.Sign(signed, Options()));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_RejectUnsupportedDocuments(IPdfSigner signer)
        {
            Assert.Throws<NotSupportedException>(() => signer.Sign(TestPdf.Create(trailerExtras: "/Encrypt 4 0 R"), Options()));
            Assert.Throws<NotSupportedException>(() => signer.Sign(TestPdf.Create(catalogExtras: "/AcroForm << /Fields [] >>"), Options()));
            Assert.Throws<NotSupportedException>(() => signer.Sign(TestPdf.Create(pageExtras: "/Annots 4 0 R"), Options()));
            Assert.Throws<NotSupportedException>(() => signer.Sign(TestPdf.CreateWithXrefStream(), Options()));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_RejectInputThatIsNotAPdf(IPdfSigner signer)
        {
            Assert.Throws<FormatException>(() => signer.Sign("hello world"u8.ToArray(), Options()));
            Assert.Throws<FormatException>(() => signer.Sign("%PDF-1.7\nno trailer here"u8.ToArray(), Options()));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_ThrowWhenSignatureDoesNotFit(IPdfSigner signer)
        {
            var extra = new X509Certificate2Collection();

            for (var i = 0; i < 12; i++)
            {
                extra.Add(TestCertificates.CreateEcdsa($"CN=Extra {i}"));
            }

            var options = new PdfSigningOptions
            {
                Certificate = TestCertificates.Rsa,
                AdditionalCertificates = extra,
                SignatureSize = PdfSigningOptions.MinSignatureSize
            };

            Assert.Throws<InvalidOperationException>(() => signer.Sign(TestPdf.Create(), options));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_ValidateOptions(IPdfSigner signer)
        {
            var pdf = TestPdf.Create();

            using var withoutKey = X509CertificateLoader.LoadCertificate(TestCertificates.Rsa.RawData);

            Assert.Throws<ArgumentException>(() => signer.Sign(pdf, new PdfSigningOptions { Certificate = withoutKey }));
            Assert.Throws<ArgumentOutOfRangeException>(() =>
                signer.Sign(pdf, new PdfSigningOptions { Certificate = TestCertificates.Rsa, SignatureSize = 10 }));
            Assert.Throws<ArgumentException>(() =>
                signer.Sign(pdf, new PdfSigningOptions { Certificate = TestCertificates.Rsa, HashAlgorithm = HashAlgorithmName.SHA1 }));
            Assert.Throws<ArgumentNullException>(() => signer.Sign((byte[])null!, Options()));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_RejectSameInputAndOutputStream(IPdfSigner signer)
        {
            using var stream = new MemoryStream(TestPdf.Create());

            Assert.Throws<ArgumentException>(() => signer.Sign(stream, stream, Options()));
        }

        private static string PdfSigningAttributesOid(HashAlgorithmName hash) => hash.Name switch
        {
            "SHA384" => "2.16.840.1.101.3.4.2.2",
            "SHA512" => "2.16.840.1.101.3.4.2.3",
            _ => "2.16.840.1.101.3.4.2.1"
        };

        private static PdfStructure PdfStructureFor(byte[] pdf) => PdfStructure.Parse(pdf);

        private static (int First, int SecondStart, int SecondLength) ReadByteRange(byte[] signed)
        {
            var match = ByteRangeRegex().Match(Encoding.Latin1.GetString(signed));

            Assert.True(match.Success);
            Assert.Equal(0, int.Parse(match.Groups[1].Value));

            return (int.Parse(match.Groups[2].Value), int.Parse(match.Groups[3].Value), int.Parse(match.Groups[4].Value));
        }

        /// <summary>Re-reads the signature from the file and checks it against the covered byte ranges.</summary>
        private static SignedCms VerifySignature(byte[] signed)
        {
            var (first, secondStart, secondLength) = ReadByteRange(signed);

            var padded = Convert.FromHexString(Encoding.ASCII.GetString(signed, first + 1, secondStart - first - 2));

            // /Contents is zero-padded; cut the DER value to its real length
            AsnDecoder.ReadEncodedValue(padded, AsnEncodingRules.BER, out _, out _, out var length);

            var content = new byte[first + secondLength];

            Buffer.BlockCopy(signed, 0, content, 0, first);
            Buffer.BlockCopy(signed, secondStart, content, first, secondLength);

            var cms = new SignedCms(new ContentInfo(content), detached: true);

            cms.Decode(padded[..length]);
            cms.CheckSignature(verifySignatureOnly: true);

            return cms;
        }

        [GeneratedRegex(@"/ByteRange \[(\d+) (\d+) (\d+) (\d+)\]")]
        private static partial Regex ByteRangeRegex();
    }
}
