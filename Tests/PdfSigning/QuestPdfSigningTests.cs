using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Text;
using System.Text.RegularExpressions;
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

                Assert.Throws<NotSupportedException>(() =>
                    new MicrosoftPdfSigner().Sign(File.ReadAllBytes(encrypted), new PdfSigningOptions { Certificate = TestCertificates.Rsa }));
            }
            finally
            {
                directory.Delete(recursive: true);
            }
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
