using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.PdfSigning;
using DevOnBike.Heimdall.PdfSigning.Abstractions;
using QuestPDF.Fluent;
using QuestPDF.Helpers;
using QuestPDF.Infrastructure;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// Signs documents produced by a real PDF generator (Skia + qpdf via QuestPDF) instead of hand-built files.
    /// </summary>
    public sealed partial class QuestPdfSigningTests
    {
        static QuestPdfSigningTests()
        {
            QuestPDF.Settings.License = LicenseType.Community;
        }

        public static TheoryData<string, IPdfSigner> Cases()
        {
            var data = new TheoryData<string, IPdfSigner>();

            foreach (var name in new[] { "plain", "compressed-off", "pdfa-2b", "pdfa-3a-pdfua", "multi-page-with-links", "qpdf-passthrough", "qpdf-linearized" })
            {
                data.Add(name, new MicrosoftPdfSigner());
                data.Add(name, new BouncyCastlePdfSigner());
            }

            return data;
        }

        [Theory]
        [MemberData(nameof(Cases))]
        public void Sign_Should_ProduceVerifiableSignature_ForQuestPdfOutput(string document, IPdfSigner signer)
        {
            var original = Generate(document);

            var signed = signer.Sign(original, new PdfSigningOptions
            {
                Certificate = TestCertificates.Rsa,
                Reason = "QuestPDF integration",
                SigningTime = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero)
            });

            Assert.Equal(original, signed[..original.Length]);

            var structure = PdfStructure.Parse(signed);

            Assert.True(structure.ReadObject(structure.Root).Dictionary.Contains("/AcroForm"));
            Assert.True(structure.ReadObject(new(structure.Size - 2, 0)).Dictionary.Contains("/ByteRange"));

            VerifySignature(signed);

            foreach (var validator in new IPdfSignatureValidator[] { new MicrosoftPdfSignatureValidator(), new BouncyCastlePdfSignatureValidator() })
            {
                var result = Assert.Single(validator.Validate(signed, TestPdf.IntegrityOnly));

                Assert.True(result.IsValid, string.Join("; ", result.Errors));
                Assert.True(result.CoversWholeDocument);
            }
        }

        [Theory]
        [MemberData(nameof(Cases))]
        public void Implementations_Compare_ShouldWork(string document, IPdfSigner _)
        {
            var original = Generate(document);
            var options = new PdfSigningOptions
            {
                Certificate = TestCertificates.Rsa,
                SigningTime = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero)
            };

            var microsoft = new MicrosoftPdfSigner().Sign(original, options);
            var bouncyCastle = new BouncyCastlePdfSigner().Sign(original, options);

            var (firstA, secondA, _) = ReadByteRange(microsoft);
            var (firstB, secondB, _) = ReadByteRange(bouncyCastle);

            Assert.Equal(firstA, firstB);
            Assert.Equal(secondA, secondB);
            Assert.Equal(microsoft[..firstA], bouncyCastle[..firstB]);
            Assert.Equal(microsoft[secondA..], bouncyCastle[secondB..]);
        }

        [Fact]
        public void Sign_Should_RejectEncryptedQuestPdfOutput()
        {
            var directory = Directory.CreateTempSubdirectory("heimdall-qpdf-");

            try
            {
                var input = Path.Combine(directory.FullName, "in.pdf");
                var encrypted = Path.Combine(directory.FullName, "enc.pdf");

                File.WriteAllBytes(input, BuildDocument());

                DocumentOperation.LoadFile(input)
                    .Encrypt(new DocumentOperation.Encryption256Bit { OwnerPassword = "owner" })
                    .Save(encrypted);

                Assert.Throws<UnsupportedPdfException>(() =>
                    new MicrosoftPdfSigner().Sign(File.ReadAllBytes(encrypted), new PdfSigningOptions { Certificate = TestCertificates.Rsa }));
            }
            finally
            {
                directory.Delete(recursive: true);
            }
        }

        /// <summary>
        /// Writes signed sample documents to disk so they can be uploaded to external validators
        /// (EU DSS, veraPDF, Adobe Reader). The directory is <c>HEIMDALL_PDF_SAMPLES</c> when set,
        /// otherwise <c>pdf-samples</c> next to the test binaries. The test certificate is exported
        /// (public part only) as <c>test-certificate.cer</c> so it can be trusted in a viewer.
        /// Set <c>HEIMDALL_TSA_URL</c> to also get a document stamped by a real RFC 3161 authority.
        /// Contents are throw-away test documents; never upload real data to public validators.
        /// </summary>
        [Fact]
        public void Export_SignedSamples_ForExternalValidation()
        {
            var directory = Environment.GetEnvironmentVariable("HEIMDALL_PDF_SAMPLES");

            if (string.IsNullOrWhiteSpace(directory))
            {
                directory = Path.Combine(AppContext.BaseDirectory, "pdf-samples");
            }

            Directory.CreateDirectory(directory);

            var signers = new (string Name, IPdfSigner Signer)[]
            {
                ("microsoft", new MicrosoftPdfSigner()),
                ("bouncycastle", new BouncyCastlePdfSigner())
            };

            var documents = new[] { "plain", "pdfa-2b", "pdfa-3a-pdfua", "multi-page-with-links", "qpdf-linearized" };
            var written = new List<string>();

            foreach (var document in documents)
            {
                var original = Generate(document);

                foreach (var (name, signer) in signers)
                {
                    var path = Path.Combine(directory, $"{document}-{name}.pdf");

                    File.WriteAllBytes(path, signer.Sign(original, new PdfSigningOptions
                    {
                        Certificate = TestCertificates.Rsa,
                        Reason = "Heimdall validation sample",
                        Location = "Warsaw"
                    }));

                    written.Add(path);
                }
            }

            var ecdsaPath = Path.Combine(directory, "plain-ecdsa-microsoft.pdf");

            File.WriteAllBytes(ecdsaPath, new MicrosoftPdfSigner().Sign(Generate("plain"), new PdfSigningOptions
            {
                Certificate = TestCertificates.Ecdsa,
                Reason = "Heimdall validation sample (ECDSA)"
            }));

            written.Add(ecdsaPath);

            File.WriteAllBytes(Path.Combine(directory, "test-certificate.cer"), TestCertificates.Rsa.Export(X509ContentType.Cert));

            // a visible signature (Polish text is folded to WinAnsi) on the first page of a real QuestPDF document
            var visible = Path.Combine(directory, "multi-page-visible-signature.pdf");

            File.WriteAllBytes(visible, new MicrosoftPdfSigner().Sign(Generate("multi-page-with-links"), new PdfSigningOptions
            {
                Certificate = TestCertificates.Rsa,
                Name = "Zażółć Gęślą",
                Reason = "Zatwierdzenie dokumentu",
                Location = "Łódź",
                Appearance = new PdfSignatureAppearance { PageNumber = 2, X = 300, Y = 60, Width = 250, Height = 70 }
            }));

            written.Add(visible);

            // a second signature on a document that is already signed
            var twice = Path.Combine(directory, "plain-two-signatures.pdf");

            File.WriteAllBytes(twice, new BouncyCastlePdfSigner().Sign(
                new MicrosoftPdfSigner().Sign(Generate("plain"), new PdfSigningOptions { Certificate = TestCertificates.Rsa, Reason = "First" }),
                new PdfSigningOptions { Certificate = TestCertificates.Ecdsa, Reason = "Second" }));

            written.Add(twice);

            // PAdES-B-T with ETSI.CAdES.detached, stamped by an in-process authority (its certificate is exported too)
            var authority = new FakeTimestampAuthority();
            var stamped = Path.Combine(directory, "plain-pades-bt-fake-tsa.pdf");

            File.WriteAllBytes(stamped, new MicrosoftPdfSigner().Sign(Generate("plain"), new PdfSigningOptions
            {
                Certificate = TestCertificates.Rsa,
                Format = PdfSignatureFormat.CadesDetached,
                TimestampClient = new MicrosoftTimestampClient(new Uri("https://tsa.example.test/"), authority.CreateClient())
            }));

            File.WriteAllBytes(Path.Combine(directory, "fake-tsa-certificate.cer"), authority.Certificate.Export(X509ContentType.Cert));
            written.Add(stamped);

            // documents built by hand to exercise the other xref layouts, signed by both implementations
            var structures = new (string Name, byte[] Pdf)[]
            {
                ("xref-stream", TestPdf.CreateWithXrefStream()),
                ("object-stream", TestPdf.CreateWithXrefStream(compressed: true, objectStream: true)),
                ("hybrid", TestPdf.CreateHybrid()),
                ("nested-pages", TestPdf.CreateNestedPages()),
                ("existing-acroform", TestPdf.Create("", "/AcroForm << /Fields [] >>"))
            };

            foreach (var (structure, pdf) in structures)
            {
                foreach (var (name, signer) in signers)
                {
                    var path = Path.Combine(directory, $"structure-{structure}-{name}.pdf");

                    File.WriteAllBytes(path, signer.Sign(pdf, new PdfSigningOptions { Certificate = TestCertificates.Rsa, Reason = structure }));
                    written.Add(path);
                }
            }

            var visibleXref = Path.Combine(directory, "structure-xref-stream-visible.pdf");

            File.WriteAllBytes(visibleXref, new BouncyCastlePdfSigner().Sign(TestPdf.CreateWithXrefStream(compressed: true, objectStream: true), new PdfSigningOptions
            {
                Certificate = TestCertificates.Rsa,
                Appearance = new PdfSignatureAppearance { PageNumber = 1, X = 20, Y = 20, Width = 160, Height = 50 }
            }));

            written.Add(visibleXref);

            // every key type x digest combination, since the Microsoft signer assembles its CMS by hand
            foreach (var (keyName, certificate) in new[] { ("rsa", TestCertificates.Rsa), ("ecdsa", TestCertificates.Ecdsa) })
            {
                foreach (var hash in new[] { HashAlgorithmName.SHA256, HashAlgorithmName.SHA384, HashAlgorithmName.SHA512 })
                {
                    foreach (var (name, signer) in signers)
                    {
                        var path = Path.Combine(directory, $"matrix-{keyName}-{hash.Name!.ToLowerInvariant()}-{name}.pdf");

                        File.WriteAllBytes(path, signer.Sign(Generate("plain"), new PdfSigningOptions { Certificate = certificate, HashAlgorithm = hash }));
                        written.Add(path);
                    }
                }
            }

            // signed file to file through the streaming path (the document is never loaded into memory)
            var streamedInput = Path.Combine(directory, "streamed-input.tmp");
            var streamed = Path.Combine(directory, "streamed-from-file.pdf");

            TestPdf.WriteLarge(streamedInput, megabytes: 4);
            new MicrosoftPdfSigner().Sign(streamedInput, streamed, new PdfSigningOptions { Certificate = TestCertificates.Rsa });
            File.Delete(streamedInput);
            written.Add(streamed);

            // optional: a large streamed file, when HEIMDALL_PDF_BIG_MB is set (megabytes)
            if (int.TryParse(Environment.GetEnvironmentVariable("HEIMDALL_PDF_BIG_MB"), out var bigMegabytes) && bigMegabytes > 0)
            {
                var bigInput = Path.Combine(directory, "big-input.tmp");
                var big = Path.Combine(directory, $"big-streamed-{bigMegabytes}mb.pdf");

                TestPdf.WriteLarge(bigInput, bigMegabytes);
                new BouncyCastlePdfSigner().Sign(bigInput, big, new PdfSigningOptions { Certificate = TestCertificates.Rsa });
                File.Delete(bigInput);
                written.Add(big);
            }

            // optional: a real authority, when HEIMDALL_TSA_URL is set (only a digest of the signature leaves the machine)
            if (Uri.TryCreate(Environment.GetEnvironmentVariable("HEIMDALL_TSA_URL"), UriKind.Absolute, out var tsaUrl))
            {
                var real = Path.Combine(directory, "plain-pades-bt-real-tsa.pdf");

                File.WriteAllBytes(real, new MicrosoftPdfSigner().Sign(Generate("plain"), new PdfSigningOptions
                {
                    Certificate = TestCertificates.Rsa,
                    Format = PdfSignatureFormat.CadesDetached,
                    TimestampClient = new MicrosoftTimestampClient(tsaUrl)
                }));

                written.Add(real);
            }

            Assert.All(written, path => Assert.True(new FileInfo(path).Length > 0));
        }

        [Fact]
        public void Sign_Should_ReportWhetherSkiaWritesAClassicXref()
        {
            // pins the assumption the whole component rests on: Skia writes a classic xref table and trailer
            var text = Encoding.Latin1.GetString(BuildDocument());

            Assert.Contains("\nxref\n", text);
            Assert.Contains("\ntrailer\n", text);
            Assert.DoesNotContain("/Type /XRef", text);
            Assert.DoesNotContain("/Type /ObjStm", text);
            Assert.DoesNotContain("/Encrypt", text);
        }

        private static byte[] Generate(string name)
        {
            switch (name)
            {
                case "plain":
                    return BuildDocument();

                case "compressed-off":
                    return BuildDocument(new DocumentSettings { CompressDocument = false });

                case "pdfa-2b":
                    return BuildDocument(new DocumentSettings { PDFA_Conformance = PDFA_Conformance.PDFA_2B });

                case "pdfa-3a-pdfua":
                    return BuildDocument(new DocumentSettings
                    {
                        PDFA_Conformance = PDFA_Conformance.PDFA_3A,
                        PDFUA_Conformance = PDFUA_Conformance.PDFUA_1
                    });

                case "multi-page-with-links":
                    return BuildDocument(pages: 12, withLinks: true);

                case "qpdf-passthrough":
                case "qpdf-linearized":
                    return RunQpdf(BuildDocument(pages: 3), linearize: name == "qpdf-linearized");

                default:
                    throw new ArgumentOutOfRangeException(nameof(name), name, null);
            }
        }

        private static byte[] BuildDocument(DocumentSettings settings = null, int pages = 1, bool withLinks = false)
        {
            return Document
                .Create(container =>
                {
                    for (var page = 1; page <= pages; page++)
                    {
                        var number = page;

                        container.Page(p =>
                        {
                            p.Size(PageSizes.A4);
                            p.Margin(40);
                            p.Content().Column(column =>
                            {
                                column.Item().Text($"Heimdall signing test, page {number}").FontSize(20).SemiBold();

                                if (withLinks)
                                {
                                    column.Item().Hyperlink("https://example.com").Text("A link").Underline();
                                }

                                column.Item().Text(Placeholders.LoremIpsum());
                            });
                            p.Footer().AlignCenter().Text(t =>
                            {
                                t.CurrentPageNumber();
                                t.Span(" / ");
                                t.TotalPages();
                            });
                        });
                    }
                })
                .WithSettings(settings ?? new DocumentSettings())
                .GeneratePdf();
        }

        private static byte[] RunQpdf(byte[] source, bool linearize)
        {
            var directory = Directory.CreateTempSubdirectory("heimdall-qpdf-");

            try
            {
                var input = Path.Combine(directory.FullName, "in.pdf");
                var output = Path.Combine(directory.FullName, "out.pdf");

                File.WriteAllBytes(input, source);

                var operation = DocumentOperation.LoadFile(input);

                if (linearize)
                {
                    operation = operation.Linearize();
                }

                operation.Save(output);

                return File.ReadAllBytes(output);
            }
            finally
            {
                directory.Delete(recursive: true);
            }
        }

        private static (int First, int SecondStart, int SecondLength) ReadByteRange(byte[] signed)
        {
            var match = ByteRangeRegex().Match(Encoding.Latin1.GetString(signed));

            Assert.True(match.Success);

            return (int.Parse(match.Groups[2].Value), int.Parse(match.Groups[3].Value), int.Parse(match.Groups[4].Value));
        }

        private static void VerifySignature(byte[] signed)
        {
            var (first, secondStart, secondLength) = ReadByteRange(signed);

            var padded = Convert.FromHexString(Encoding.ASCII.GetString(signed, first + 1, secondStart - first - 2));

            System.Formats.Asn1.AsnDecoder.ReadEncodedValue(padded, System.Formats.Asn1.AsnEncodingRules.BER, out _, out _, out var length);

            var content = new byte[first + secondLength];

            Buffer.BlockCopy(signed, 0, content, 0, first);
            Buffer.BlockCopy(signed, secondStart, content, first, secondLength);

            var cms = new SignedCms(new ContentInfo(content), detached: true);

            cms.Decode(padded[..length]);
            cms.CheckSignature(verifySignatureOnly: true);
        }

        [GeneratedRegex(@"/ByteRange \[(\d+) (\d+) (\d+) (\d+)\]")]
        private static partial Regex ByteRangeRegex();
    }
}
