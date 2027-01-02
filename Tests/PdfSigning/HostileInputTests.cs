using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.PdfSigning;
using DevOnBike.Heimdall.PdfSigning.Abstractions;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// The signer and the validator read files from untrusted parties. These tests feed them deliberately hostile
    /// documents and require a clean <see cref="FormatException"/> (or the documented
    /// <see cref="NotSupportedException"/>), a "not valid" verdict, or a bounded amount of work, never a crash,
    /// a hang, a raw framework exception or a forged "valid".
    /// </summary>
    public sealed class HostileInputTests
    {
        private static PdfSigningOptions Options(X509Certificate2 certificate = null) => new()
        {
            Certificate = certificate ?? TestCertificates.Rsa,
            SigningTime = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero)
        };

        public static TheoryData<IPdfSigner> Signers() => new() { new MicrosoftPdfSigner(), new BouncyCastlePdfSigner() };

        public static TheoryData<IPdfSignatureValidator> Validators() =>
            new() { new MicrosoftPdfSignatureValidator(), new BouncyCastlePdfSignatureValidator() };

        public static TheoryData<IPdfSigner, IPdfSignatureValidator> Pairs() => new()
        {
            { new MicrosoftPdfSigner(), new MicrosoftPdfSignatureValidator() },
            { new BouncyCastlePdfSigner(), new BouncyCastlePdfSignatureValidator() },
            { new MicrosoftPdfSigner(), new BouncyCastlePdfSignatureValidator() },
            { new BouncyCastlePdfSigner(), new MicrosoftPdfSignatureValidator() }
        };

        private static byte[] Latin1(string text) => Encoding.Latin1.GetBytes(text);

        private static IPdfSignatureValidator[] BothValidators() =>
            [new MicrosoftPdfSignatureValidator(), new BouncyCastlePdfSignatureValidator()];

        // ---------------------------------------------------------------- nesting (stack overflow)

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_RejectDeeplyNestedArrays(IPdfSigner signer)
        {
            var pdf = TestPdf.Create(trailerExtras: "/X " + new string('[', 50_000) + new string(']', 50_000));

            Assert.Throws<MalformedPdfException>(() => signer.Sign(pdf, Options()));
        }

        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_RejectDeeplyNestedArrays(IPdfSignatureValidator validator)
        {
            var pdf = TestPdf.Create(trailerExtras: "/X " + new string('[', 50_000) + new string(']', 50_000));

            Assert.Throws<MalformedPdfException>(() => validator.Validate(pdf));
        }

        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_RejectDeeplyNestedDictionaries(IPdfSignatureValidator validator)
        {
            var pdf = TestPdf.Create(trailerExtras: "/X " + string.Concat(Enumerable.Repeat("<< /K ", 30_000)) + string.Concat(Enumerable.Repeat(">> ", 30_000)));

            Assert.Throws<MalformedPdfException>(() => validator.Validate(pdf));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_StillAcceptReasonableNesting(IPdfSigner signer)
        {
            var pdf = TestPdf.Create(trailerExtras: "/X " + new string('[', 30) + new string(']', 30));

            Assert.NotEmpty(signer.Sign(pdf, Options()));
        }

        [Fact]
        public void Scanner_Should_RejectUnterminatedHexStringAndDeepNesting()
        {
            Assert.Throws<MalformedPdfException>(() => new PdfScanner(Latin1("<ABCDEF"), 0).SkipValue());
            Assert.Throws<MalformedPdfException>(() => new PdfScanner(Latin1(new string('[', 100_000)), 0).SkipValue());
            Assert.Throws<MalformedPdfException>(() => new PdfScanner(Latin1(string.Concat(Enumerable.Repeat("<< /A ", 100_000))), 0).ReadDictionary());
        }

        // ---------------------------------------------------------------- lying /Size

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_NotOverwriteObjects_WhenTheTrailerSizeLies(IPdfSigner signer)
        {
            var original = TestPdf.Create();
            var lying = Latin1(Encoding.Latin1.GetString(original).Replace("/Size 5", "/Size 2", StringComparison.Ordinal));

            var signed = signer.Sign(lying, Options());

            // object 2 is the page tree and 4 the page content: the signature dictionary must not have taken either number
            Assert.Contains("/Type /Pages", PdfStructure.Parse(signed).ReadObject(new PdfRef(2, 0)).Dictionary.Text());
            Assert.Contains("/Length", PdfStructure.Parse(signed).ReadObject(new PdfRef(4, 0)).Dictionary.Text());
            Assert.True(new MicrosoftPdfSignatureValidator().Validate(signed, TestPdf.IntegrityOnly).Single().IsValid);
        }

        // ---------------------------------------------------------------- dates

        [Fact]
        public void ParseDate_Should_RejectNonAsciiDigits_WithoutThrowing()
        {
            Assert.Null(AbstractPdfSignatureValidator.ParseDate("D:\u0662\u0660\u0662\u0666\u0660\u0661\u0660\u0662"));
            Assert.Null(AbstractPdfSignatureValidator.ParseDate("D:2026\uFF10\uFF11"));
            Assert.Null(AbstractPdfSignatureValidator.ParseDate("D:20261301000000Z"));
            Assert.Null(AbstractPdfSignatureValidator.ParseDate("D:20260102030405+99'99'"));
            Assert.Equal(new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero), AbstractPdfSignatureValidator.ParseDate("D:20260102030405Z"));
        }

        // ---------------------------------------------------------------- /Contents padding

        [Theory]
        [MemberData(nameof(Pairs))]
        public void Validate_Should_RejectDataAfterTheCmsInsideContents(IPdfSigner signer, IPdfSignatureValidator validator)
        {
            var signed = signer.Sign(TestPdf.Create(), Options());

            Assert.True(validator.Validate(signed, TestPdf.IntegrityOnly).Single().IsValid);

            var text = Encoding.Latin1.GetString(signed);
            var contentsEnd = text.IndexOf('>', text.IndexOf("/Contents <", StringComparison.Ordinal));
            var tampered = (byte[])signed.Clone();

            tampered[contentsEnd - 2] = (byte)'4'; // the last padding byte becomes 0x41
            tampered[contentsEnd - 1] = (byte)'1';

            var result = Assert.Single(validator.Validate(tampered, TestPdf.IntegrityOnly));

            Assert.False(result.IsValid);
            Assert.False(result.IntegrityValid);
            Assert.Contains(result.Errors, e => e.Contains("zero padding"));
        }

        // ---------------------------------------------------------------- offsets and lengths from the file

        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_NotChokeOnAnAbsurdStreamLength(IPdfSignatureValidator validator)
        {
            var pdf = Latin1(Regex.Replace(Encoding.Latin1.GetString(TestPdf.CreateWithXrefStream()), @"/Length \d+", "/Length 2147483647"));

            AssertWellBehaved(() => validator.Validate(pdf), "huge /Length");
        }

        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_RejectAnObjectStreamThatDeclaresMoreObjectsThanItCanHold(IPdfSignatureValidator validator)
        {
            var pdf = Latin1(Regex.Replace(Encoding.Latin1.GetString(TestPdf.CreateWithXrefStream()), @"/N \d+", "/N 2000000000"));

            Assert.Throws<MalformedPdfException>(() => validator.Validate(pdf));
        }

        [Fact]
        public void Decoder_Should_RejectAbsurdPredictorParameters()
        {
            var dictionary = new PdfScanner(
                Latin1("<< /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 2000000000 /Colors 3 /BitsPerComponent 16 >> >>"), 0).ReadDictionary();

            Assert.Throws<MalformedPdfException>(() => PdfStreamDecoder.Decode(dictionary, Deflate(new byte[100])));
        }

        // ---------------------------------------------------------------- decompression and table bombs

        [Fact]
        public void Structure_Should_RejectAnObjectStreamThatInflatesBeyondTheLimit()
        {
            var pdf = BuildWithObjectStreams(streams: 1, decodedBytesEach: PdfLimits.MaxDecodedStream + 1024);
            var structure = PdfStructure.Parse(pdf);

            // object 5 lives in object stream 4, which inflates to more than the per-stream limit
            Assert.Throws<MalformedPdfException>(() => structure.ReadObject(new PdfRef(5, 0)));
        }

        [Fact]
        public void Structure_Should_ChargeAllStructuralStreamsAgainstOneBudget()
        {
            // three streams of 50 MB each pass the per-stream limit but together exceed the document limit
            var pdf = BuildWithObjectStreams(streams: 3, decodedBytesEach: 50 * 1024 * 1024);
            var structure = PdfStructure.Parse(pdf);

            Assert.NotNull(structure.ReadObject(new PdfRef(7, 0)));
            Assert.NotNull(structure.ReadObject(new PdfRef(8, 0)));
            Assert.Throws<MalformedPdfException>(() => structure.ReadObject(new PdfRef(9, 0)));
        }

        [Fact]
        public void Structure_Should_RejectMoreCrossReferenceEntriesThanTheLimit()
        {
            var pdf = BuildWithHugeXrefIndex(PdfLimits.MaxXrefEntries + 1000);

            Assert.Throws<MalformedPdfException>(() => PdfStructure.Parse(pdf));
        }

        /// <summary>
        /// A document whose cross-reference stream says: objects 1-3 ordinary, <paramref name="streams"/> object streams
        /// (objects 4..), and one small object inside each of them (the next numbers), every stream padded to a given decoded size.
        /// </summary>
        private static byte[] BuildWithObjectStreams(int streams, int decodedBytesEach)
        {
            using var file = new MemoryStream();
            var offsets = new Dictionary<int, long>();

            void Write(string text) => file.Write(Latin1(text));

            void Plain(int number, string body)
            {
                offsets[number] = file.Length;
                Write($"{number} 0 obj\n{body}\nendobj\n");
            }

            Write("%PDF-1.7\n");
            Plain(1, "<< /Type /Catalog /Pages 2 0 R >>");
            Plain(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
            Plain(3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>");

            for (var i = 0; i < streams; i++)
            {
                var objectNumber = 4 + streams + i;
                var header = $"{objectNumber} 0 ";
                var body = new byte[decodedBytesEach];

                Array.Fill(body, (byte)' ');
                Latin1(header + "<< >>").CopyTo(body, 0);

                var packed = Deflate(body);

                offsets[4 + i] = file.Length;
                Write($"{4 + i} 0 obj\n<< /Type /ObjStm /N 1 /First {header.Length} /Filter /FlateDecode /Length {packed.Length} >>\nstream\n");
                file.Write(packed);
                Write("\nendstream\nendobj\n");
            }

            var xrefNumber = 4 + 2 * streams;
            var rows = new MemoryStream();

            void Row(int kind, long second, int third)
            {
                rows.WriteByte((byte)kind);
                rows.Write(new[] { (byte)(second >> 24), (byte)(second >> 16), (byte)(second >> 8), (byte)second });
                rows.Write(new[] { (byte)(third >> 8), (byte)third });
            }

            offsets[xrefNumber] = file.Length;

            Row(0, 0, 65535);

            for (var number = 1; number <= xrefNumber; number++)
            {
                if (number >= 4 + streams && number < xrefNumber)
                {
                    Row(2, 4 + (number - 4 - streams), 0);
                }
                else
                {
                    Row(1, offsets[number], 0);
                }
            }

            Write($"{xrefNumber} 0 obj\n<< /Type /XRef /Size {xrefNumber + 1} /W [1 4 2] /Root 1 0 R /Length {rows.Length} >>\nstream\n");
            file.Write(rows.ToArray());
            Write($"\nendstream\nendobj\nstartxref\n{offsets[xrefNumber]}\n%%EOF\n");

            return file.ToArray();
        }

        private static byte[] BuildWithHugeXrefIndex(int entries)
        {
            using var file = new MemoryStream();

            void Write(string text) => file.Write(Latin1(text));

            Write("%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n");

            var packed = Deflate(new byte[entries * 7]);
            var offset = file.Length;

            Write($"2 0 obj\n<< /Type /XRef /Size {entries} /Index [0 {entries}] /W [1 4 2] /Root 1 0 R /Filter /FlateDecode /Length {packed.Length} >>\nstream\n");
            file.Write(packed);
            Write($"\nendstream\nendobj\nstartxref\n{offset}\n%%EOF\n");

            return file.ToArray();
        }

        private static byte[] Deflate(byte[] data)
        {
            using var output = new MemoryStream();

            using (var zlib = new ZLibStream(output, CompressionLevel.SmallestSize, leaveOpen: true))
            {
                zlib.Write(data);
            }

            return output.ToArray();
        }

        // ---------------------------------------------------------------- amplification and counts

        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_NotReparseTheSameObjectForEveryReference(IPdfSignatureValidator validator)
        {
            var big = "<< /FT /Sig " + string.Join(' ', Enumerable.Range(0, 8000).Select(i => $"/K{i} {i}")) + " >>";
            var fields = string.Join(' ', Enumerable.Repeat("5 0 R", 30_000));
            var pdf = TestPdf.Create(catalogExtras: $"/AcroForm << /Fields [{fields}] >>", extraObjects: big);

            var stopwatch = Stopwatch.StartNew();

            validator.Validate(pdf);

            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(5), $"took {stopwatch.Elapsed}");
        }

        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_RefuseAnAbsurdNumberOfSignatures(IPdfSignatureValidator validator)
        {
            int Run(int count)
            {
                var bodies = new List<string> { "<< /Type /Sig /Filter /Adobe.PPKLite >>" };

                bodies.AddRange(Enumerable.Range(0, count).Select(i => $"<< /FT /Sig /T (f{i}) /V 5 0 R >>"));

                var references = string.Join(' ', Enumerable.Range(0, count).Select(i => $"{6 + i} 0 R"));

                return validator.Validate(TestPdf.Create(catalogExtras: $"/AcroForm << /Fields [{references}] >>", extraObjects: [.. bodies])).Count;
            }

            Assert.Equal(PdfLimits.MaxSignatures, Run(PdfLimits.MaxSignatures));
            Assert.Throws<MalformedPdfException>(() => Run(PdfLimits.MaxSignatures + 1));
        }

        // ---------------------------------------------------------------- validator verdicts

        [Theory]
        [MemberData(nameof(Pairs))]
        public void Validate_Should_NotAcceptARevisionAppendedAfterTheLastSignature(IPdfSigner signer, IPdfSignatureValidator validator)
        {
            var twice = signer.Sign(signer.Sign(TestPdf.Create(), Options()), Options(TestCertificates.Ecdsa));

            Assert.All(validator.Validate(twice, TestPdf.IntegrityOnly), r => Assert.True(r.IsValid));

            var extended = TestPdf.WithUpdatedPage(twice, "/Rotate 90");

            Assert.All(validator.Validate(extended, TestPdf.IntegrityOnly), r =>
            {
                Assert.False(r.IsValid);
                Assert.True(r.IntegrityValid);
            });
        }

        [Theory]
        [MemberData(nameof(Pairs))]
        public void Validate_Should_LetCallersRequireThatTheSignatureCoversTheWholeFile(IPdfSigner signer, IPdfSignatureValidator validator)
        {
            var twice = signer.Sign(signer.Sign(TestPdf.Create(), Options()), Options(TestCertificates.Ecdsa));

            var results = validator.Validate(twice, new PdfValidationOptions { ValidateCertificateChain = false, RequireWholeDocumentCoverage = true });

            Assert.False(results[0].IsValid);
            Assert.True(results[1].IsValid);
        }

        [Theory]
        [InlineData("1.3.14.3.2.26", 2048, "weak digest")]
        [InlineData("2.16.840.1.101.3.4.2.1", 1024, "1024 bits")]
        public void Validate_Should_RejectWeakAlgorithmsUnlessAllowed(string digestOid, int rsaBits, string expected)
        {
            var certificate = TestCertificates.CreateCustom($"CN=Weak {rsaBits}", rsaBits);
            var forged = ReSign(new MicrosoftPdfSigner().Sign(TestPdf.Create(), Options()), "/adbe.pkcs7.detached", certificate, digestOid);

            foreach (var validator in BothValidators())
            {
                var strict = Assert.Single(validator.Validate(forged, TestPdf.IntegrityOnly));

                Assert.True(strict.IntegrityValid);   // the signature itself is genuine...
                Assert.False(strict.IsValid);         // ...but worth nothing
                Assert.Contains(strict.Errors, e => e.Contains(expected));

                Assert.True(Assert.Single(validator.Validate(forged, new PdfValidationOptions { ValidateCertificateChain = false, AllowWeakAlgorithms = true })).IsValid);
            }
        }

        // The digest algorithm of a SignerInfo is outside what the signature covers, and both CMS libraries read SHA-1 and
        // MD5 there under the names of the matching RSA signature algorithms as well. A list of weak names let these
        // signatures through as valid; the policy is now a list of what is accepted.
        [Theory]
        [InlineData("1.3.14.3.2.26", "1.2.840.113549.1.1.5", "SHA-1")]      // SHA-1 written as sha1WithRSAEncryption
        [InlineData("1.2.840.113549.2.5", "1.2.840.113549.1.1.4", "MD5")]   // MD5 written as md5WithRSAEncryption
        public void Validate_Should_RejectAWeakDigestWrittenUnderAnotherName(string digestOid, string aliasOid, string expected)
        {
            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), Options());
            var forged = ReplaceSignature(signed, "/adbe.pkcs7.detached",
                content => CmsForge.SignWithDigest(content, TestCertificates.Rsa, digestOid, aliasOid));

            foreach (var validator in BothValidators())
            {
                var strict = Assert.Single(validator.Validate(forged, TestPdf.IntegrityOnly));

                Assert.True(strict.IntegrityValid, $"{validator.GetType().Name}: {string.Join("; ", strict.Errors)}");   // the library does read the alias...
                Assert.False(strict.IsValid);                                                                             // ...and the policy refuses it
                Assert.Contains(strict.Errors, e => e.Contains($"weak digest algorithm {expected}"));

                Assert.True(Assert.Single(validator.Validate(forged, new PdfValidationOptions { ValidateCertificateChain = false, AllowWeakAlgorithms = true })).IsValid);
            }
        }

        [Fact]
        public void Validate_Should_AcceptOnlyTheListedDigests()
        {
            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), Options());

            // SHA-224 was on no list of weak names; it is not on the list of accepted digests
            var sha224 = ReplaceSignature(signed, "/adbe.pkcs7.detached",
                content => CmsForge.SignWithDigest(content, TestCertificates.Rsa, "2.16.840.1.101.3.4.2.4"));

            var byBouncyCastle = Assert.Single(new BouncyCastlePdfSignatureValidator().Validate(sha224, TestPdf.IntegrityOnly));

            Assert.True(byBouncyCastle.IntegrityValid, string.Join("; ", byBouncyCastle.Errors));
            Assert.False(byBouncyCastle.IsValid);
            Assert.Contains(byBouncyCastle.Errors, e => e.Contains("2.16.840.1.101.3.4.2.4") && e.Contains("not one of the accepted"));

            // the platform cannot compute SHA-224 at all: not valid there either, for its own reason
            Assert.False(Assert.Single(new MicrosoftPdfSignatureValidator().Validate(sha224, TestPdf.IntegrityOnly)).IsValid);

            // the list itself, entry by entry: SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384, SHA3-512 and nothing else
            string[] listed =
            [
                "2.16.840.1.101.3.4.2.1", "2.16.840.1.101.3.4.2.2", "2.16.840.1.101.3.4.2.3",
                "2.16.840.1.101.3.4.2.8", "2.16.840.1.101.3.4.2.9", "2.16.840.1.101.3.4.2.10"
            ];

            Assert.All(listed, oid => Assert.Null(AbstractPdfSignatureValidator.WeakDigest(oid, "The signature")));

            string[] notListed =
            [
                null, "", "1.3.14.3.2.26", "1.2.840.113549.2.5", "1.2.840.113549.1.1.5", "1.2.840.113549.1.1.4",
                "2.16.840.1.101.3.4.2.4", "2.16.840.1.101.3.4.2.7", "2.16.840.1.101.3.4.2.11", "2.16.840.1.101.3.4.2.12",
                "1.2.840.113549.1.1.11", "2.16.840.1.101.3.4.2"
            ];

            Assert.All(notListed, oid => Assert.NotNull(AbstractPdfSignatureValidator.WeakDigest(oid, "The signature")));

            // a SHA-3 signature from end to end (Bouncy Castle computes SHA-3 on every platform)
            var sha3 = ReplaceSignature(signed, "/adbe.pkcs7.detached",
                content => CmsForge.SignWithDigest(content, TestCertificates.Rsa, "2.16.840.1.101.3.4.2.8"));
            var sha3Result = Assert.Single(new BouncyCastlePdfSignatureValidator().Validate(sha3, TestPdf.IntegrityOnly));

            Assert.True(sha3Result.IsValid, string.Join("; ", sha3Result.Errors));

            // control: what the signers of this library can produce stays valid
            foreach (var accepted in new[] { "2.16.840.1.101.3.4.2.1", "2.16.840.1.101.3.4.2.2", "2.16.840.1.101.3.4.2.3" })
            {
                var resigned = ReSign(signed, "/adbe.pkcs7.detached", TestCertificates.Rsa, accepted);

                foreach (var validator in BothValidators())
                {
                    var result = Assert.Single(validator.Validate(resigned, TestPdf.IntegrityOnly));

                    Assert.True(result.IsValid, $"{accepted} {validator.GetType().Name}: {string.Join("; ", result.Errors)}");
                }
            }
        }

        [Theory]
        [InlineData("1.3.6.1.5.5.7.3.1", null, "not intended for signing documents")]   // TLS server certificate
        [InlineData(null, X509KeyUsageFlags.KeyEncipherment, "key usage")]
        [InlineData("1.3.6.1.5.5.7.3.4", X509KeyUsageFlags.DigitalSignature, null)]      // e-mail protection: fine
        public void Validate_Should_CheckThePurposeOfTheSignerCertificate(string eku, X509KeyUsageFlags? usage, string expectedError)
        {
            var certificate = TestCertificates.CreateCustom("CN=Purpose test", 2048, usage, eku);
            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), Options(certificate));

            foreach (var validator in BothValidators())
            {
                var result = Assert.Single(validator.Validate(signed, TestPdf.IntegrityOnly));

                Assert.Equal(expectedError is null, result.IsValid);

                if (expectedError is not null)
                {
                    Assert.Contains(result.Errors, e => e.Contains(expectedError));
                    Assert.True(Assert.Single(validator.Validate(signed, new PdfValidationOptions { ValidateCertificateChain = false, AllowAnyCertificatePurpose = true })).IsValid);
                }
            }
        }

        [Fact]
        public void Validate_Should_RequireSigningCertificateAttribute_ForCades_ButNotForPlainPkcs7()
        {
            var original = new MicrosoftPdfSigner().Sign(TestPdf.Create(), Options());

            // a CMS made by SignedCms has no signingCertificate attribute
            var plain = ReSign(original, "/adbe.pkcs7.detached", TestCertificates.Rsa, "2.16.840.1.101.3.4.2.1");
            var cades = ReSign(original, "/ETSI.CAdES.detached", TestCertificates.Rsa, "2.16.840.1.101.3.4.2.1");

            foreach (var validator in BothValidators())
            {
                Assert.True(Assert.Single(validator.Validate(plain, TestPdf.IntegrityOnly)).IsValid);

                var result = Assert.Single(validator.Validate(cades, TestPdf.IntegrityOnly));

                Assert.False(result.IsValid);
                Assert.Contains(result.Errors, e => e.Contains("signingCertificate"));
            }
        }

        [Fact]
        public void ValidationOptions_Should_BeSafeByDefault()
        {
            var options = new PdfValidationOptions();

            Assert.False(options.AllowWeakAlgorithms);
            Assert.False(options.AllowAnyCertificatePurpose);
            Assert.False(options.AllowCertificateDownloads);
            Assert.False(options.RequireWholeDocumentCoverage);
            Assert.Equal(X509RevocationMode.NoCheck, options.RevocationMode);
            Assert.True(options.ValidateCertificateChain);
            Assert.Equal(256L * 1024 * 1024, options.MaxDocumentLength);
        }

        // ---------------------------------------------------------------- document size

        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_RejectADocumentLargerThanMaxDocumentLength_FromArrayStreamAndFile(IPdfSignatureValidator validator)
        {
            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), Options());
            var exact = new PdfValidationOptions { ValidateCertificateChain = false, MaxDocumentLength = signed.Length };
            var oneByteLess = new PdfValidationOptions { ValidateCertificateChain = false, MaxDocumentLength = signed.Length - 1 };
            var path = Path.Combine(Path.GetTempPath(), $"heimdall-size-{Guid.NewGuid():N}.pdf");

            try
            {
                File.WriteAllBytes(path, signed);

                // a document of exactly the limit is read
                Assert.True(Assert.Single(validator.Validate(signed, exact)).IsValid);
                Assert.True(Assert.Single(validator.Validate(new MemoryStream(signed), exact)).IsValid);
                Assert.True(Assert.Single(validator.Validate(new ForwardOnlyStream(signed), exact)).IsValid);
                Assert.True(Assert.Single(validator.Validate(path, exact)).IsValid);

                // one byte more than the limit is not
                Assert.Throws<MalformedPdfException>(() => validator.Validate(signed, oneByteLess));
                Assert.Throws<MalformedPdfException>(() => validator.Validate(new MemoryStream(signed), oneByteLess));
                Assert.Throws<MalformedPdfException>(() => validator.Validate(new ForwardOnlyStream(signed), oneByteLess));
                Assert.Throws<MalformedPdfException>(() => validator.Validate(path, oneByteLess));
            }
            finally
            {
                File.Delete(path);
            }
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void Validate_Should_StopReadingAStream_ThatGivesMoreThanMaxDocumentLength(bool claimsToBeShort)
        {
            const int limit = 1024 * 1024;

            foreach (var validator in BothValidators())
            {
                // a stream that never ends; with claimsToBeShort it is seekable and says it holds 10 bytes
                var stream = new EndlessStream(claimsToBeShort);

                Assert.Throws<MalformedPdfException>(() => validator.Validate(stream, new PdfValidationOptions { MaxDocumentLength = limit }));

                // the stream was not drained: at most the limit and one read buffer
                Assert.InRange(stream.BytesGiven, limit, limit + 128 * 1024);
            }
        }

        [Theory]
        [InlineData(0)]
        [InlineData(-1)]
        [InlineData(long.MinValue)]
        public void Validate_Should_Throw_ArgumentOutOfRangeException_ForAMaxDocumentLengthBelowOne(long maxDocumentLength)
        {
            var pdf = TestPdf.Create();
            var options = new PdfValidationOptions { MaxDocumentLength = maxDocumentLength };

            foreach (var validator in BothValidators())
            {
                Assert.Throws<ArgumentOutOfRangeException>(() => validator.Validate(pdf, options));
                Assert.Throws<ArgumentOutOfRangeException>(() => validator.Validate(new MemoryStream(pdf), options));

                // the option is checked before the file is opened: this path does not exist
                Assert.Throws<ArgumentOutOfRangeException>(() => validator.Validate(Path.Combine(Path.GetTempPath(), $"heimdall-absent-{Guid.NewGuid():N}.pdf"), options));
            }
        }

        [Theory]
        [InlineData(long.MaxValue)]
        [InlineData(4L * 1024 * 1024 * 1024)]
        public void Validate_Should_RejectAStreamOfThreeGigabytes_WithoutReadingIt_WhateverTheLimitSays(long maxDocumentLength)
        {
            // a document lives in one array, so no limit can admit 3 GiB: the answer must come before the first read
            foreach (var validator in BothValidators())
            {
                var stream = new ClaimedLengthStream(3L * 1024 * 1024 * 1024);

                Assert.Throws<MalformedPdfException>(() => validator.Validate(stream, new PdfValidationOptions { MaxDocumentLength = maxDocumentLength }));
            }
        }

        [Fact]
        public void Validate_Should_ReadASeekableStream_WhoseLengthCannotBeAsked()
        {
            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), Options());

            foreach (var validator in BothValidators())
            {
                Assert.True(Assert.Single(validator.Validate(new ForwardOnlyStream(signed, claimsToSeek: true), TestPdf.IntegrityOnly)).IsValid);
            }
        }

        // ---------------------------------------------------------------- chain building over the document's certificates

        [Fact]
        public void Validate_Should_NotThrow_AndNotTrust_WhenTheSignatureEmbedsHundredsOfLookAlikeAuthorities()
        {
            // default options build the chain from certificates the document brings. 500 self-signed authorities with one
            // name made the Windows chain engine answer CryptographicException("An unknown chain building error occurred").
            var notBefore = DateTimeOffset.UtcNow.AddDays(-1);
            var notAfter = DateTimeOffset.UtcNow.AddDays(30);
            var authorities = new X509Certificate2Collection();
            X509Certificate2 issuer = null;

            for (var i = 0; i < 500; i++)
            {
                var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                var request = new CertificateRequest("CN=Evil CA", key, HashAlgorithmName.SHA256);

                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));

                var authority = request.CreateSelfSigned(notBefore, notAfter);

                issuer ??= authority;
                authorities.Add(X509CertificateLoader.LoadCertificate(authority.RawData));
            }

            using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var leafRequest = new CertificateRequest("CN=Signer", leafKey, HashAlgorithmName.SHA256);

            leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation, true));

            using var issued = leafRequest.Create(issuer, notBefore, notAfter, [1, 2, 3, 4]);
            using var withKey = issued.CopyWithPrivateKey(leafKey);
            using var leaf = X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);

            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), new PdfSigningOptions
            {
                Certificate = leaf,
                AdditionalCertificates = authorities,
                SignatureSize = PdfSigningOptions.MaxSignatureSize
            });

            foreach (var validator in BothValidators())
            {
                // the signature itself is genuine
                Assert.True(Assert.Single(validator.Validate(signed, TestPdf.IntegrityOnly)).IsValid);

                var result = Assert.Single(validator.Validate(signed));

                Assert.True(result.IntegrityValid);
                Assert.False(result.CertificateChainValid);
                Assert.False(result.IsValid);
                Assert.Contains(result.Errors, e => e.StartsWith("Certificate chain:", StringComparison.Ordinal));
            }
        }

        [Fact]
        public void Validate_Should_ReportAnUntrustedChain_NotThrow_ForAVerificationTimeTheChainEngineRefuses()
        {
            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), Options());
            var options = new PdfValidationOptions { VerificationTime = new DateTimeOffset(1500, 1, 1, 0, 0, 0, TimeSpan.Zero) };

            foreach (var validator in BothValidators())
            {
                var result = Assert.Single(validator.Validate(signed, options));

                Assert.False(result.CertificateChainValid);
                Assert.False(result.IsValid);
            }
        }

        /// <summary>Says it holds <paramref name="length"/> bytes and must never be read.</summary>
        private sealed class ClaimedLengthStream(long length) : Stream
        {
            public override bool CanRead => true;

            public override bool CanSeek => true;

            public override bool CanWrite => false;

            public override long Length => length;

            public override long Position { get => 0; set => throw new NotSupportedException(); }

            public override int Read(byte[] buffer, int offset, int count) =>
                throw new InvalidOperationException("Test guard: the validator read a stream it had to refuse by its length.");

            public override void Flush() { }

            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

            public override void SetLength(long value) => throw new NotSupportedException();

            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        }

        /// <summary>Gives its bytes once, front to back, and cannot tell its length (a network stream).</summary>
        private sealed class ForwardOnlyStream(byte[] content, bool claimsToSeek = false) : Stream
        {
            private int _position;

            public override bool CanRead => true;

            // with claimsToSeek it says it can seek, and then cannot tell its length
            public override bool CanSeek => claimsToSeek;

            public override bool CanWrite => false;

            public override long Length => throw new NotSupportedException();

            public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

            public override int Read(byte[] buffer, int offset, int count)
            {
                // short reads, as a socket gives them
                var take = Math.Min(Math.Min(count, 1000), content.Length - _position);

                Array.Copy(content, _position, buffer, offset, take);
                _position += take;

                return take;
            }

            public override void Flush() { }

            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

            public override void SetLength(long value) => throw new NotSupportedException();

            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        }

        /// <summary>
        /// Never reaches its end. To keep a broken validator from eating the test machine's memory it throws (an
        /// exception type the validator does not document) once far more was read than any limit used in these tests.
        /// </summary>
        private sealed class EndlessStream(bool claimsToBeShort) : Stream
        {
            private const long Guard = 64L * 1024 * 1024;

            public long BytesGiven { get; private set; }

            public override bool CanRead => true;

            public override bool CanSeek => claimsToBeShort;

            public override bool CanWrite => false;

            public override long Length => claimsToBeShort ? 10 : throw new NotSupportedException();

            public override long Position { get => claimsToBeShort ? 0 : throw new NotSupportedException(); set => throw new NotSupportedException(); }

            public override int Read(byte[] buffer, int offset, int count)
            {
                if (BytesGiven > Guard)
                {
                    throw new InvalidOperationException("Test guard: the validator read far past its limit.");
                }

                Array.Fill(buffer, (byte)'%', offset, count);
                BytesGiven += count;

                return count;
            }

            public override void Flush() { }

            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

            public override void SetLength(long value) => throw new NotSupportedException();

            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        }

        // The size rule asked only the key types it knew (RSA, EC) and let every other type through. A DSA key of 1024 bits
        // with SHA-256 was a valid signature for the Bouncy Castle validator (the platform does not verify DSA in CMS).
        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_RefuseASignerKeyOfATypeThatThePolicyDoesNotKnow(IPdfSignatureValidator validator)
        {
            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), Options());
            var forged = ReplaceSignature(signed, "/adbe.pkcs7.detached", CmsForge.SignWithDsa);

            var result = Assert.Single(validator.Validate(forged, TestPdf.IntegrityOnly));

            Assert.False(result.IsValid);

            if (validator is BouncyCastlePdfSignatureValidator)
            {
                // the signature itself is genuine: only the policy refuses it, and the opt-out takes the refusal away
                Assert.True(result.IntegrityValid, string.Join("; ", result.Errors));
                Assert.Contains(result.Errors, e => e.Contains("1.2.840.10040.4.1", StringComparison.Ordinal));

                var lenient = new PdfValidationOptions { ValidateCertificateChain = false, AllowWeakAlgorithms = true };

                Assert.True(Assert.Single(validator.Validate(forged, lenient)).IsValid);
            }
        }

        [Fact]
        public void KeyPolicy_Should_MeasureAnRsaKeyThatIsWrittenUnderThePssIdentifier()
        {
            // GetRSAPublicKey returns null for this identifier, so a rule that asks it alone accepts a key of any size
            var small = AbstractPdfSignatureValidator.WeakKey(CmsForge.CertificateWithPssKey(1024), "The signer's");

            Assert.NotNull(small);
            Assert.Contains("1024 bits", small, StringComparison.Ordinal);

            Assert.Null(AbstractPdfSignatureValidator.WeakKey(CmsForge.CertificateWithPssKey(2048), "The signer's"));
            Assert.Null(AbstractPdfSignatureValidator.WeakKey(TestCertificates.Rsa, "The signer's"));
            Assert.Null(AbstractPdfSignatureValidator.WeakKey(TestCertificates.Ecdsa, "The signer's"));
            Assert.NotNull(AbstractPdfSignatureValidator.WeakKey(TestCertificates.CreateCustom("CN=Small", 1024), "The signer's"));
        }

        // ---------------------------------------------------------------- a key that costs the reader much

        internal static readonly string[] CostlyKeyNames =
            ["RSA 16384", "RSA 8193", "RSA exponent 8191", "RSA-PSS 16384", "DSA 16384", "Diffie-Hellman 16384", "EC with a curve of its own"];

        public static TheoryData<string> CostlyKeys() => new(CostlyKeyNames);

        /// <summary>A public key that a CMS library checks for seconds (the first, the fourth and the fifth) or that the bound refuses for its type or size.</summary>
        internal static byte[] CostlyKey(string name) => name switch
        {
            "RSA 16384" => HostileKeys.Rsa(16384, 17),
            "RSA 8193" => HostileKeys.Rsa(8193, 17),
            "RSA exponent 8191" => HostileKeys.Rsa(8192, 8191),
            "RSA-PSS 16384" => HostileKeys.Rsa(16384, 17, HostileKeys.RsaPssOid),
            "DSA 16384" => HostileKeys.Dsa(16384, 16383),
            "Diffie-Hellman 16384" => HostileKeys.DiffieHellman(16384),
            "EC with a curve of its own" => HostileKeys.EcWithACurveOfItsOwn(),
            _ => throw new ArgumentOutOfRangeException(nameof(name), name, null)
        };

        // The signer of a document chooses the key in its certificate, and a CMS library checks a key with arithmetic
        // before it checks a signature: Bouncy Castle spent 4 to 9 seconds on one signature with such a key. The bound
        // is applied first, in both validators, so the error is the one of the bound and not the one of a failed check
        // (the key below cannot verify this signature, so a validator that verifies first reports another error).
        [Theory]
        [MemberData(nameof(CostlyKeys))]
        public void Validate_Should_RefuseTheKeyOfASigner_BeforeACmsLibraryGetsIt(string name)
        {
            const string sha256 = "2.16.840.1.101.3.4.2.1";

            var signer = TestCertificates.Rsa;
            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), new PdfSigningOptions
            {
                Certificate = signer,
                SigningTime = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero),
                SignatureSize = 32768
            });

            var certificate = CmsForge.CertificateWithKey(signer, CostlyKey(name));
            var forged = ReplaceSignature(signed, "/adbe.pkcs7.detached",
                content => CmsForge.WithCertificate(CmsForge.SignWithDigest(content, signer, sha256), certificate));

            using var loaded = X509CertificateLoader.LoadCertificate(certificate);

            var expected = PublicKeyBounds.Error(loaded, "The signer's");

            Assert.NotNull(expected);

            // the option that accepts weak algorithms does not take the bound away: it is a bound on work
            var lenient = new PdfValidationOptions { ValidateCertificateChain = false, AllowWeakAlgorithms = true };

            foreach (var validator in BothValidators())
            {
                Assert.True(Assert.Single(validator.Validate(signed, lenient)).IsValid);

                var result = Assert.Single(validator.Validate(forged, lenient));

                Assert.False(result.IsValid);
                Assert.False(result.IntegrityValid);
                Assert.Contains(expected, result.Errors);

                // The chain engine verifies with the key too, so it does not get the key either: the chain of this
                // certificate, which is its own issuer and is trusted here, is not built.
                var withChain = new PdfValidationOptions { AllowWeakAlgorithms = true, TrustedCertificates = [loaded] };
                var chained = Assert.Single(validator.Validate(forged, withChain));

                Assert.False(chained.IsValid);
                Assert.False(chained.CertificateChainValid);
                Assert.Contains($"Certificate chain: The chain is not built. {expected.Replace("The signer's", "The certificate's", StringComparison.Ordinal)}", chained.Errors);
            }
        }

        [Fact]
        public void ACertificateOfTheDocument_WhoseKeyTheBoundRefuses_Should_NotChangeAValidSignature()
        {
            // a genuine signature; the document also carries a certificate with a key that the bound refuses
            var signer = TestCertificates.Rsa;
            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), new PdfSigningOptions { Certificate = signer, SignatureSize = 32768 });
            var other = TestCertificates.CreateRsa("CN=Carried Along");
            var carried = CmsForge.CertificateWithKey(other, HostileKeys.Rsa(16384, 17));
            var options = new PdfValidationOptions { TrustedCertificates = [X509CertificateLoader.LoadCertificate(signer.RawData)] };

            var forged = ReplaceSignature(signed, "/adbe.pkcs7.detached", content =>
            {
                var cms = new SignedCms(new ContentInfo(content), detached: true);

                cms.ComputeSignature(new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, signer));
                cms.AddCertificate(X509CertificateLoader.LoadCertificate(carried));

                return cms.Encode();
            });

            foreach (var validator in BothValidators())
            {
                // the signature stays valid: the carried certificate is not part of the chain, and it is left out
                var result = Assert.Single(validator.Validate(forged, options));

                Assert.True(result.IsValid, string.Join("; ", result.Errors));
                Assert.True(result.CertificateChainValid);
            }
        }

        // Both sub-filters are detached signatures. Where the structure also carries content, Bouncy Castle digests the
        // bytes of the document and the platform digests the carried content and then the bytes of the document. So a
        // signature of the signer over a longer message that ends with the bytes of a document was a valid signature of
        // that document for the platform validator, and a signature that carried the whole document was valid for the
        // Bouncy Castle validator only.
        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void Validate_Should_RefuseASignatureThatCarriesContentOfItsOwn(bool aLongerMessage)
        {
            var signer = TestCertificates.Rsa;
            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), new PdfSigningOptions { Certificate = signer, SignatureSize = 65536 });
            var control = ReplaceSignature(signed, "/adbe.pkcs7.detached", content => CmsForge.SignWithContentType(content, signer, DataOid, DataOid));
            var forged = ReplaceSignature(signed, "/adbe.pkcs7.detached", content => aLongerMessage
                ? CmsForge.SignWithCarriedContent("Pay to the bearer. "u8.ToArray(), content, signer)
                : CmsForge.SignWithCarriedContent(content, [], signer));

            foreach (var validator in BothValidators())
            {
                Assert.True(Assert.Single(validator.Validate(control, TestPdf.IntegrityOnly)).IsValid);

                var result = Assert.Single(validator.Validate(forged, TestPdf.IntegrityOnly));

                Assert.False(result.IsValid, validator.GetType().Name);
                Assert.False(result.IntegrityValid);

                // the library that verifies such a signature by itself is the one that the rule of the shared validator stops
                if (aLongerMessage == validator is MicrosoftPdfSignatureValidator)
                {
                    Assert.Contains("The signature carries content of its own; the signature of a document is detached.", result.Errors);
                }
            }
        }

        // ---------------------------------------------------------------- a signature of another protocol

        private const string DataOid = "1.2.840.113549.1.7.1";
        private const string TstInfoOid = "1.2.840.113549.1.9.16.1.4";
        private const string AuthenticodeOid = "1.3.6.1.4.1.311.2.1.4";

        // A key signs for several protocols, and each CMS signature states what its content is. Neither validator asked:
        // a genuine signature over the bytes of the document whose content type was that of a time-stamp token or of a
        // signed program was a valid signature of the document. The field is outside the signature and the attribute is
        // inside; the platform does not compare them, so the rule reads both.
        [Theory]
        [InlineData(TstInfoOid, TstInfoOid)]
        [InlineData(AuthenticodeOid, AuthenticodeOid)]
        [InlineData(DataOid, TstInfoOid)]
        [InlineData(TstInfoOid, DataOid)]
        public void Validate_Should_RefuseASignatureOverAnotherContentTypeThanData(string fieldOid, string signedOid)
        {
            var signer = TestCertificates.Rsa;
            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), Options());

            byte[] Forge(string field, string attribute) =>
                ReplaceSignature(signed, "/adbe.pkcs7.detached", content => CmsForge.SignWithContentType(content, signer, field, attribute));

            var control = Forge(DataOid, DataOid);
            var forged = Forge(fieldOid, signedOid);
            var other = fieldOid == DataOid ? signedOid : fieldOid;

            foreach (var validator in BothValidators())
            {
                // control: the same forge with the content type of a document is a valid signature
                var genuine = Assert.Single(validator.Validate(control, TestPdf.IntegrityOnly));

                Assert.True(genuine.IsValid, string.Join("; ", genuine.Errors));

                var result = Assert.Single(validator.Validate(forged, TestPdf.IntegrityOnly));

                Assert.False(result.IsValid);
                Assert.False(result.IntegrityValid);

                // Bouncy Castle refuses a field that differs from the attribute by itself; in every other case the
                // signature verifies, and only the rule of the shared validator refuses it
                if (fieldOid == signedOid || validator is MicrosoftPdfSignatureValidator)
                {
                    Assert.Contains(result.Errors, e => e.Contains(other, StringComparison.Ordinal) && e.Contains($"data ({DataOid})", StringComparison.Ordinal));
                }
            }
        }

        // CMS requires the content-type attribute wherever a signature has signed attributes. The platform verifies a
        // signature without it, and then nothing that the signature covers says what the content is.
        [Fact]
        public void Validate_Should_RefuseSignedAttributesThatNameNoContentType()
        {
            var signer = TestCertificates.Rsa;
            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), Options());
            var control = ReplaceSignature(signed, "/adbe.pkcs7.detached", content => CmsForge.SignWithContentType(content, signer, DataOid, DataOid));
            var forged = ReplaceSignature(signed, "/adbe.pkcs7.detached", content => CmsForge.SignWithoutContentTypeAttribute(content, signer));

            foreach (var validator in BothValidators())
            {
                Assert.True(Assert.Single(validator.Validate(control, TestPdf.IntegrityOnly)).IsValid);

                var result = Assert.Single(validator.Validate(forged, TestPdf.IntegrityOnly));

                Assert.False(result.IsValid, validator.GetType().Name);
                Assert.False(result.IntegrityValid);

                // Bouncy Castle refuses such a signature by itself; for the platform the rule of the shared validator does
                if (validator is MicrosoftPdfSignatureValidator)
                {
                    Assert.Contains("The signed attributes do not name a content type.", result.Errors);
                }
            }
        }

        /// <summary>
        /// Replaces the signature of an already signed document with one made by <paramref name="certificate"/> and
        /// <paramref name="digestOid"/> through <see cref="SignedCms"/> (which can do what the library's signers refuse to do),
        /// optionally switching the sub-filter (same length, so the byte ranges stay valid).
        /// </summary>
        private static byte[] ReSign(byte[] signed, string subFilter, X509Certificate2 certificate, string digestOid) =>
            ReplaceSignature(signed, subFilter, content =>
            {
                var cms = new SignedCms(new ContentInfo(content), detached: true);

                cms.ComputeSignature(new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, certificate) { DigestAlgorithm = new Oid(digestOid) });

                return cms.Encode();
            });

        // The signingCertificate attribute is signed, and it names the certificate that the signer meant. A signature
        // whose attribute names another certificate, or cannot be read, is not the signature of the certificate that
        // verified it. Each row is a genuine signature with one such attribute, and the control is the same signature
        // with the right hash: nothing but the check of the attribute can tell the two apart.
        [Theory]
        [InlineData(true, "another certificate", null, "The signingCertificate attribute does not match the certificate the signature was verified with.")]
        [InlineData(false, "another certificate", null, "The signingCertificate attribute does not match the certificate the signature was verified with.")]
        [InlineData(true, "version 2 under SHA-1", "1.3.14.3.2.26", "The signingCertificate attribute could not be checked:")]
        [InlineData(true, "no certificate at all", null, "The signingCertificate attribute could not be checked:")]
        [InlineData(false, "no certificate at all", null, "The signingCertificate attribute could not be checked:")]
        public void Validate_Should_RefuseASignatureWhoseSigningCertificateAttributeDoesNotNameItsSigner(bool version2, string what, string hashOid, string expected)
        {
            var signer = TestCertificates.Rsa;
            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), new PdfSigningOptions { Certificate = signer, SignatureSize = 65536 });
            var right = version2 ? SHA256.HashData(signer.RawData) : SHA1.HashData(signer.RawData);

            var named = what switch
            {
                "another certificate" => right.Select((b, i) => i == 0 ? (byte)(b ^ 1) : b).ToArray(),
                "version 2 under SHA-1" => SHA1.HashData(signer.RawData),
                _ => null
            };

            var control = ReplaceSignature(signed, "/adbe.pkcs7.detached", content => CmsForge.SignWithSigningCertificate(content, signer, version2, right));
            var forged = ReplaceSignature(signed, "/adbe.pkcs7.detached", content => CmsForge.SignWithSigningCertificate(content, signer, version2, named, hashOid));

            foreach (var validator in BothValidators())
            {
                Assert.True(Assert.Single(validator.Validate(control, TestPdf.IntegrityOnly)).IsValid, validator.GetType().Name);

                var result = Assert.Single(validator.Validate(forged, TestPdf.IntegrityOnly));

                Assert.False(result.IsValid, validator.GetType().Name);
                Assert.False(result.IntegrityValid);
                Assert.Contains(result.Errors, e => e.StartsWith(expected, StringComparison.Ordinal));
            }
        }

        // The outer ContentInfo of a signature says what the structure is. It is outside the signature, so everybody can
        // write another type there. Bouncy Castle reads the structure as signed data whatever the field says, and the
        // platform refuses it: one file, two answers. The shared validator requires id-signedData.
        [Theory]
        [InlineData("1.2.840.113549.1.7.1")]        // id-data
        [InlineData("1.2.840.113549.1.7.3")]        // id-envelopedData
        [InlineData("1.2.840.113549.1.9.16.1.4")]   // id-ct-TSTInfo
        public void Validate_Should_RefuseASignatureWhoseStructureDoesNotSayThatItIsSignedData(string outerContentType)
        {
            const string signedData = "1.2.840.113549.1.7.2";

            var signer = TestCertificates.Rsa;
            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), new PdfSigningOptions { Certificate = signer, SignatureSize = 65536 });

            byte[] Forge(string type) => ReplaceSignature(signed, "/adbe.pkcs7.detached", content =>
            {
                var cms = new SignedCms(new ContentInfo(content), detached: true);

                cms.ComputeSignature(new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, signer));

                return CmsForge.WithOuterContentType(cms.Encode(), type);
            });

            var control = Forge(signedData);
            var forged = Forge(outerContentType);

            foreach (var validator in BothValidators())
            {
                Assert.True(Assert.Single(validator.Validate(control, TestPdf.IntegrityOnly)).IsValid, validator.GetType().Name);

                var result = Assert.Single(validator.Validate(forged, TestPdf.IntegrityOnly));

                Assert.False(result.IsValid, validator.GetType().Name);
                Assert.False(result.IntegrityValid, validator.GetType().Name);

                // the platform refuses the structure when it decodes it; for Bouncy Castle the rule of the shared validator does
                if (validator is BouncyCastlePdfSignatureValidator)
                {
                    Assert.Contains($"The signature is not CMS signed data ({signedData}): its structure states the type {outerContentType}.", result.Errors);
                }
            }
        }

        // The name of the sub-filter comes from the document, and a name token of PDF ends only at white space or at
        // a delimiter: its sender can put control characters into it. The error that repeats the name is one line.
        [Fact]
        public void Validate_Should_NotRepeatControlCharactersOfASubFilterName_InItsError()
        {
            const string name = "/x\u0085forged\u001Bc\u000B\u007Fyyyyyyy";

            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), Options());
            var forged = Latin1(Encoding.Latin1.GetString(signed).Replace("/adbe.pkcs7.detached", name, StringComparison.Ordinal));

            Assert.Equal("/adbe.pkcs7.detached".Length, name.Length);
            Assert.NotEqual(signed, forged);

            foreach (var validator in BothValidators())
            {
                var result = Assert.Single(validator.Validate(forged, TestPdf.IntegrityOnly));

                Assert.False(result.IsValid);
                Assert.Contains("The signature format '/x' is not supported (only adbe.pkcs7.detached and ETSI.CAdES.detached).", result.Errors);
                Assert.All(result.Errors, error => Assert.DoesNotContain(error, char.IsControl));
            }
        }

        // The scanner gives "not there" as null, and then it has not moved: the caller reads the same bytes as
        // something else. A reference is no direct integer, and an integer before "obj" is no reference.
        [Fact]
        public void Scanner_Should_NotMove_WhenTheValueIsNotThere()
        {
            var reference = new PdfScanner(Latin1("12 0 R 7"), 0);

            Assert.Null(reference.ReadDirectInt());
            Assert.Equal(0, reference.Position);
            Assert.True(reference.ReadRef() is { Number: 12, Generation: 0 });
            Assert.Equal(7, reference.ReadDirectInt());

            var header = new PdfScanner(Latin1("12 0 obj"), 0);

            Assert.Null(header.ReadRef());
            Assert.Equal(0, header.Position);
            Assert.Equal(12, header.ReadDirectInt());
            Assert.Equal(0, header.ReadDirectInt());
            Assert.Null(header.ReadInt());

            var name = new PdfScanner(Latin1("/Name 3"), 0);

            Assert.Null(name.ReadInt());
            Assert.Null(name.ReadDirectInt());
            Assert.Null(name.ReadRef());
            Assert.Equal(0, name.Position);
        }

        // An entry that is there and is no offset is an error of the document, not an entry that is absent.
        [Theory]
        [InlineData("/Prev null")]
        [InlineData("/Prev 1 0 R")]
        [InlineData("/Prev 0")]
        [InlineData("/Prev (12)")]
        public void Parser_Should_RefuseAPrevEntryThatIsNoOffset(string entry)
        {
            var updated = Encoding.Latin1.GetString(TestPdf.WithUpdatedPage(TestPdf.Create(), "/Rotate 90"));
            var genuine = Assert.Single(Regex.Matches(updated, @"/Prev \d+"));

            // control: the chain of the document is read
            Assert.Contains("/Rotate 90", PdfStructure.Parse(Latin1(updated)).FindFirstPage(new PdfRef(2, 0)).Dictionary.Text());

            var forged = Latin1(updated.Remove(genuine.Index, genuine.Length).Insert(genuine.Index, entry));

            Assert.Equal("Malformed PDF: invalid /Prev offset.", Assert.Throws<MalformedPdfException>(() => PdfStructure.Parse(forged)).Message);
        }

        [Fact]
        public void Parser_Should_RefuseAnXRefStmEntryOfZero()
        {
            var hybrid = Encoding.Latin1.GetString(TestPdf.CreateHybrid());
            var genuine = Assert.Single(Regex.Matches(hybrid, @"/XRefStm \d+"));
            var forged = Latin1(hybrid.Remove(genuine.Index, genuine.Length).Insert(genuine.Index, "/XRefStm 0"));

            Assert.Equal("Malformed PDF: invalid /XRefStm offset.", Assert.Throws<MalformedPdfException>(() => PdfStructure.Parse(forged)).Message);
        }

        // /Colors, /BitsPerComponent and /Columns with the value 0 are read as their defaults (1, 8 and 1), as an
        // entry that is absent: the table of such a document is the table of the genuine one.
        [Fact]
        public void Parser_Should_ReadAZeroInTheDecodeParameters_AsTheDefault()
        {
            const string parameters = "/Predictor 12 /Columns 7 >>";

            var genuine = Encoding.Latin1.GetString(TestPdf.CreateWithXrefStream());

            Assert.Single(Regex.Matches(genuine, Regex.Escape(parameters)));

            var expected = PdfStructure.Parse(Latin1(genuine));
            var actual = PdfStructure.Parse(Latin1(genuine.Replace(parameters, "/Predictor 12 /Columns 7 /Colors 0 /BitsPerComponent 0 >>", StringComparison.Ordinal)));

            Assert.Equal(expected.Size, actual.Size);
            Assert.Equal(expected.Root, actual.Root);

            for (var number = 1; number < expected.Size - 1; number++)
            {
                Assert.Equal(expected.ReadObject(new PdfRef(number, 0)).Dictionary.Text(), actual.ReadObject(new PdfRef(number, 0)).Dictionary.Text());
            }
        }

        /// <summary>
        /// Replaces the signature of an already signed document with the CMS that <paramref name="createCms"/> makes over the
        /// signed bytes, optionally switching the sub-filter (same length, so the byte ranges stay valid).
        /// </summary>
        private static byte[] ReplaceSignature(byte[] signed, string subFilter, Func<byte[], byte[]> createCms)
        {
            Assert.Equal("/adbe.pkcs7.detached".Length, subFilter.Length);

            var forged = Latin1(Encoding.Latin1.GetString(signed).Replace("/adbe.pkcs7.detached", subFilter, StringComparison.Ordinal));
            var match = Regex.Match(Encoding.Latin1.GetString(forged), @"/ByteRange \[0 (\d+) (\d+) (\d+)\]");
            var gapStart = int.Parse(match.Groups[1].Value);
            var gapEnd = int.Parse(match.Groups[2].Value);
            var tail = int.Parse(match.Groups[3].Value);

            var content = new byte[gapStart + tail];

            Buffer.BlockCopy(forged, 0, content, 0, gapStart);
            Buffer.BlockCopy(forged, gapEnd, content, gapStart, tail);

            var hex = Convert.ToHexString(createCms(content)).PadRight(gapEnd - gapStart - 2, '0');

            Assert.Equal(gapEnd - gapStart - 2, hex.Length);
            Latin1(hex).CopyTo(forged, gapStart + 1);

            return forged;
        }

        [Theory]
        [MemberData(nameof(Pairs))]
        public void Validate_Should_NotLetAThrowawaySignatureVouchForAppendedContent(IPdfSigner signer, IPdfSignatureValidator validator)
        {
            // the attack: A signs, the attacker appends a changed revision and signs it with a certificate of their own
            var attacker = TestCertificates.CreateRsa("CN=Attacker");
            var forged = signer.Sign(TestPdf.WithUpdatedPage(signer.Sign(TestPdf.Create(), Options()), "/Rotate 90"), Options(attacker));
            var trustOnlyA = new PdfValidationOptions { ValidateCertificateChain = true, TrustedCertificates = new X509Certificate2Collection(TestCertificates.Rsa) };

            var results = validator.Validate(forged, trustOnlyA);

            Assert.False(results[0].IsValid);   // A's signature: the file changed after it and the only later signature is untrusted
            Assert.Contains(results[0].Errors, e => e.Contains("after the last signature"));
            Assert.False(results[1].IsValid);   // the attacker's: untrusted
        }

        [Theory]
        [MemberData(nameof(Pairs))]
        public void Validate_Should_AcceptAppendedRevisions_OnlyWhenTheCallerAsksFor(IPdfSigner signer, IPdfSignatureValidator validator)
        {
            var extended = TestPdf.WithUpdatedPage(signer.Sign(TestPdf.Create(), Options()), "/Rotate 90");

            Assert.False(Assert.Single(validator.Validate(extended, TestPdf.IntegrityOnly)).IsValid);
            Assert.True(Assert.Single(validator.Validate(extended, new PdfValidationOptions { ValidateCertificateChain = false, AllowDataAfterLastSignature = true })).IsValid);
        }

        [Fact]
        public void Validate_Should_NotThrow_ForAMalformedCertificateExtension_AndAgreeAcrossValidators()
        {
            using var key = RSA.Create(2048);
            var request = new CertificateRequest("CN=Broken extension", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            request.CertificateExtensions.Add(new X509Extension(new Oid("2.5.29.15"), [1, 2, 3], critical: false)); // not a DER KeyUsage
            request.CertificateExtensions.Add(new X509Extension(new Oid("2.5.29.37"), [1, 2, 3], critical: false)); // not a DER ExtendedKeyUsage

            using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
            using var usable = X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);

            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), Options(usable));

            foreach (var validator in BothValidators())
            {
                AssertWellBehaved(() => Assert.False(Assert.Single(validator.Validate(signed, TestPdf.IntegrityOnly)).IsValid), validator.GetType().Name);
            }
        }

        [Fact]
        public void Validate_Should_NotLetOneFieldTreeBeWalkedOverAndOverAgain()
        {
            // a field whose /Kids is a 100 000 entry array of references to itself: parsed once, not once per entry
            var kids = "[" + string.Join(' ', Enumerable.Repeat("5 0 R", 100_000)) + "]";
            var pdf = TestPdf.Create(catalogExtras: "/AcroForm << /Fields [5 0 R] >>", extraObjects: ["<< /FT /Sig /T (a) /Kids 6 0 R >>", kids]);

            foreach (var validator in BothValidators())
            {
                var stopwatch = Stopwatch.StartNew();

                validator.Validate(pdf);

                Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(3), $"took {stopwatch.Elapsed}");
            }
        }

        public static IEnumerable<object[]> StructuredDocuments()
        {
            yield return ["xref-stream", TestPdf.CreateWithXrefStream(compressed: false, objectStream: false)];
            yield return ["compressed", TestPdf.CreateWithXrefStream()];
            yield return ["hybrid", TestPdf.CreateHybrid()];
        }

        /// <summary>
        /// Every single byte of the document, in turn, replaced by a few characteristic values. Random damage rarely hits the
        /// few dozen bytes of a deflate payload; this cannot miss them (a corrupt deflate stream once leaked a ZLibException).
        /// </summary>
        [Theory]
        [MemberData(nameof(StructuredDocuments))]
        public void EveryByteDamaged_Should_BeHandledCleanly(string name, byte[] pdf)
        {
            var signer = new MicrosoftPdfSigner();
            var validator = new MicrosoftPdfSignatureValidator();
            var stopwatch = Stopwatch.StartNew();

            for (var offset = 0; offset < pdf.Length; offset++)
            {
                foreach (var value in new byte[] { 0x00, 0x20, 0xFF })
                {
                    if (pdf[offset] == value)
                    {
                        continue;
                    }

                    var damaged = (byte[])pdf.Clone();

                    damaged[offset] = value;

                    AssertWellBehaved(() => signer.Sign(damaged, Options()), $"Sign {name} @{offset}={value}");
                    AssertWellBehaved(() => validator.Validate(damaged), $"Validate {name} @{offset}={value}");
                }
            }

            Assert.True(stopwatch.Elapsed < TimeSpan.FromMinutes(2), $"took {stopwatch.Elapsed}");
        }

        // ---------------------------------------------------------------- signing side

        public static IEnumerable<object[]> CertifiedDocuments()
        {
            // /TransformParams before /TransformMethod, inline reference
            yield return ["<< /Type /Sig /Reference [<< /TransformParams << /P 1 /V /1.2 /Type /TransformParams >> /TransformMethod /DocMDP /Type /SigRef >>] >>", null, true];

            // /Reference and /TransformParams as indirect objects
            yield return ["<< /Type /Sig /Reference 6 0 R >>", "[<< /TransformMethod /DocMDP /TransformParams 7 0 R >>]", true];

            // level 2 allows form filling and signing
            yield return ["<< /Type /Sig /Reference [<< /TransformMethod /DocMDP /TransformParams << /P 2 >> >>] >>", null, false];

            // /P missing means level 2
            yield return ["<< /Type /Sig /Reference [<< /TransformMethod /DocMDP /TransformParams << >> >>] >>", null, false];
        }

        [Theory]
        [MemberData(nameof(CertifiedDocuments))]
        public void Sign_Should_RefuseDocumentsCertifiedAtLevelOne_HoweverTheyAreWritten(string signatureBody, string referenceArray, bool refused)
        {
            var objects = new List<string> { signatureBody };

            if (referenceArray is not null)
            {
                objects.Add(referenceArray);          // object 6
                objects.Add("<< /P 1 /V /1.2 >>");   // object 7
            }

            var pdf = TestPdf.Create(catalogExtras: "/Perms << /DocMDP 5 0 R >>", extraObjects: [.. objects]);

            if (refused)
            {
                Assert.Throws<UnsupportedPdfException>(() => new MicrosoftPdfSigner().Sign(pdf, Options()));
            }
            else
            {
                Assert.NotEmpty(new MicrosoftPdfSigner().Sign(pdf, Options()));
            }
        }

        [Fact]
        public void Options_Should_RejectDottedFieldNamesAndAbsurdRectangles()
        {
            var signer = new MicrosoftPdfSigner();
            var pdf = TestPdf.Create();

            Assert.Throws<ArgumentException>(() => signer.Sign(pdf, new PdfSigningOptions { Certificate = TestCertificates.Rsa, FieldName = "a.b" }));

            foreach (var rectangle in new[] { (1e15, 0.0, 100.0, 50.0), (0.0, 0.0, 1e15, 50.0), (-1e9, 0.0, 100.0, 50.0), (double.PositiveInfinity, 0.0, 100.0, 50.0) })
            {
                Assert.Throws<ArgumentException>(() => signer.Sign(pdf, new PdfSigningOptions
                {
                    Certificate = TestCertificates.Rsa,
                    Appearance = new PdfSignatureAppearance { X = rectangle.Item1, Y = rectangle.Item2, Width = rectangle.Item3, Height = rectangle.Item4 }
                }));
            }
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void SignInPlace_Should_KeepThePermissionsOfTheOriginalFile(IPdfSigner signer)
        {
            if (OperatingSystem.IsWindows())
            {
                return; // Unix file modes only
            }

            var directory = Directory.CreateTempSubdirectory("heimdall-mode-");

            try
            {
                var path = Path.Combine(directory.FullName, "doc.pdf");
                var mode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead;

                File.WriteAllBytes(path, TestPdf.Create());
                File.SetUnixFileMode(path, mode);

                signer.Sign(path, path, Options());

                Assert.Equal(mode, File.GetUnixFileMode(path));
            }
            finally
            {
                directory.Delete(recursive: true);
            }
        }

        // ---------------------------------------------------------------- random damage

        public static IEnumerable<object[]> FuzzDocuments()
        {
            yield return ["classic", TestPdf.Create()];
            yield return ["xref-stream", TestPdf.CreateWithXrefStream(compressed: false, objectStream: false)];
            yield return ["compressed", TestPdf.CreateWithXrefStream()];
            yield return ["hybrid", TestPdf.CreateHybrid()];
            yield return ["nested", TestPdf.CreateNestedPages()];
        }

        /// <summary>
        /// Flips random bytes of valid documents and truncates them. Whatever is left must be handled with
        /// <see cref="FormatException"/>/<see cref="NotSupportedException"/> or processed normally: no other exception type, no hang.
        /// </summary>
        [Theory]
        [MemberData(nameof(FuzzDocuments))]
        public void RandomDamage_Should_AlwaysBeHandledCleanly(string name, byte[] pdf)
        {
            var signer = new MicrosoftPdfSigner();
            var validators = BothValidators();
            var signed = signer.Sign(pdf, Options());
            var random = new Random(20261220);
            var stopwatch = Stopwatch.StartNew();

            for (var round = 0; round < 250; round++)
            {
                foreach (var (label, source) in new[] { ("unsigned", pdf), ("signed", signed) })
                {
                    var damaged = (byte[])source.Clone();

                    for (var hit = random.Next(1, 9); hit > 0; hit--)
                    {
                        damaged[random.Next(damaged.Length)] = (byte)random.Next(256);
                    }

                    if (random.Next(4) == 0)
                    {
                        damaged = damaged[..random.Next(1, damaged.Length)];
                    }

                    var description = $"{name} {label} round {round}";

                    AssertWellBehaved(() => signer.Sign(damaged, Options()), $"Sign {description}");

                    foreach (var validator in validators)
                    {
                        AssertWellBehaved(() => validator.Validate(damaged), $"{validator.GetType().Name} {description}");
                    }
                }
            }

            Assert.True(stopwatch.Elapsed < TimeSpan.FromMinutes(2), $"took {stopwatch.Elapsed}");
        }

        private static void AssertWellBehaved(Action action, string description)
        {
            try
            {
                action();
            }
            catch (Exception exception) when (exception is MalformedPdfException or UnsupportedPdfException)
            {
                // the documented ways to say "this is not a document I can work with"
            }
            catch (Exception exception)
            {
                Assert.Fail($"{description}: {exception.GetType().Name}: {exception.Message}");
            }
        }
    }
}
