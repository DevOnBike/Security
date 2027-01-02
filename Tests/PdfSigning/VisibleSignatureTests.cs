using System.Text;
using System.Text.RegularExpressions;
using DevOnBike.Heimdall.PdfSigning;
using DevOnBike.Heimdall.PdfSigning.Abstractions;

namespace DevOnBike.Security.Tests.PdfSigning
{
    public sealed partial class VisibleSignatureTests
    {
        private static readonly DateTimeOffset FixedTime = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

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

        public static TheoryData<IPdfSigner> Signers() => new() { new MicrosoftPdfSigner(), new BouncyCastlePdfSigner() };

        private static PdfSigningOptions Options(PdfSignatureAppearance appearance) => new()
        {
            Certificate = TestCertificates.Rsa,
            SigningTime = FixedTime,
            Reason = "Approved",
            Location = "Warsaw",
            Name = "Jan Kowalski",
            Appearance = appearance
        };

        [Theory]
        [MemberData(nameof(Pairs))]
        public void Sign_Should_ProduceVisibleSignature_ThatValidates(IPdfSigner signer, IPdfSignatureValidator validator)
        {
            var original = TestPdf.Create();

            var signed = signer.Sign(original, Options(new PdfSignatureAppearance { X = 50, Y = 60, Width = 200, Height = 70 }));

            Assert.Equal(original, signed[..original.Length]);

            var result = Assert.Single(validator.Validate(signed, TestPdf.IntegrityOnly));

            Assert.True(result.IsValid, string.Join("; ", result.Errors));

            var structure = PdfStructure.Parse(signed);
            var widget = structure.ReadObject(new(6, 0)).Dictionary;
            var form = structure.ReadObject(new(7, 0)).Dictionary;

            Assert.Equal(8, structure.Size);
            Assert.Equal("[50 60 250 130]", widget.Text(widget.Entries.Single(e => e.Key == "/Rect")));
            Assert.True(widget.GetRef("/AP") is not null || widget.Text().Contains("/AP << /N 7 0 R >>", StringComparison.Ordinal));
            Assert.Equal("/Form", form.GetName("/Subtype"));
            Assert.Equal("[0 0 200 70]", form.Text(form.Entries.Single(e => e.Key == "/BBox")));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_DrawTheDefaultText(IPdfSigner signer)
        {
            var signed = signer.Sign(TestPdf.Create(), Options(new PdfSignatureAppearance()));
            var text = Encoding.Latin1.GetString(signed);

            Assert.Contains("(Digitally signed by Jan Kowalski) Tj", text);
            Assert.Contains("(Date: 2026-01-02 03:04:05 UTC) Tj", text);
            Assert.Contains("(Reason: Approved) Tj", text);
            Assert.Contains("(Location: Warsaw) Tj", text);
            Assert.Contains("/BaseFont /Helvetica", text);
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_DrawCustomTextWithoutBorder(IPdfSigner signer)
        {
            var signed = signer.Sign(TestPdf.Create(), Options(new PdfSignatureAppearance { Text = "Approved (v2)\nby Legal", Border = false }));
            var text = Encoding.Latin1.GetString(signed);

            Assert.Contains(@"(Approved \(v2\)) Tj", text);
            Assert.Contains("(by Legal) Tj", text);
            Assert.DoesNotContain(" re S", text);
            Assert.DoesNotContain("Digitally signed", text);
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_PlaceSignatureOnTheRequestedPage_ThroughNestedPageTree(IPdfSigner signer)
        {
            // document order of the pages: 5, 6, 4
            foreach (var (pageNumber, expectedObject) in new[] { (1, 5), (2, 6), (3, 4) })
            {
                var signed = signer.Sign(TestPdf.CreateNestedPages(), Options(new PdfSignatureAppearance { PageNumber = pageNumber }));
                var structure = PdfStructure.Parse(signed);

                var page = structure.ReadObject(new(expectedObject, 0)).Dictionary;
                var widget = structure.ReadObject(new(structure.Size - 2, 0)).Dictionary; // signature, widget, appearance are the last three

                Assert.True(page.Contains("/Annots"), $"page {pageNumber} should be object {expectedObject}");
                Assert.Contains($"/P {expectedObject} 0 R", widget.Text());
            }
        }

        // The walk goes by the page count that a node states: a node that states no pages is not entered. The page
        // tree of this document states 0 for the node with the pages 5 and 6, so its one page is object 4.
        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_SkipANodeOfThePageTree_ThatStatesNoPages(IPdfSigner signer)
        {
            const string node = "/Kids [5 0 R 6 0 R] /Count 2";

            var genuine = Encoding.Latin1.GetString(TestPdf.CreateNestedPages());

            Assert.Contains(node, genuine);

            var pdf = Encoding.Latin1.GetBytes(genuine.Replace(node, "/Kids [5 0 R 6 0 R] /Count 0", StringComparison.Ordinal));
            var signed = signer.Sign(pdf, Options(new PdfSignatureAppearance { PageNumber = 1 }));
            var structure = PdfStructure.Parse(signed);

            Assert.Contains("/P 4 0 R", structure.ReadObject(new(structure.Size - 2, 0)).Dictionary.Text());
            Assert.Throws<ArgumentOutOfRangeException>(() => signer.Sign(pdf, Options(new PdfSignatureAppearance { PageNumber = 2 })));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_RejectPageBeyondTheDocument(IPdfSigner signer)
        {
            Assert.Throws<ArgumentOutOfRangeException>(() =>
                signer.Sign(TestPdf.CreateNestedPages(), Options(new PdfSignatureAppearance { PageNumber = 4 })));
        }

        [Theory]
        [MemberData(nameof(Pairs))]
        public void Sign_Should_ProduceVisibleSignature_InXrefStreamDocument(IPdfSigner signer, IPdfSignatureValidator validator)
        {
            var signed = signer.Sign(TestPdf.CreateWithXrefStream(), Options(new PdfSignatureAppearance()));

            Assert.True(Assert.Single(validator.Validate(signed, TestPdf.IntegrityOnly)).IsValid);

            var structure = PdfStructure.Parse(signed);

            Assert.True(structure.UsesXrefStream);
            Assert.Equal("/Form", structure.ReadObject(new(structure.Size - 2, 0)).Dictionary.GetName("/Subtype"));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_AllowSeveralVisibleSignatures(IPdfSigner signer)
        {
            var first = signer.Sign(TestPdf.Create(), Options(new PdfSignatureAppearance { Y = 36 }));
            var second = signer.Sign(first, Options(new PdfSignatureAppearance { Y = 110 }));

            var results = new MicrosoftPdfSignatureValidator().Validate(second, TestPdf.IntegrityOnly);

            Assert.Equal(2, results.Count);
            Assert.All(results, r => Assert.True(r.IsValid));
            Assert.Equal(2, Regex.Matches(Encoding.Latin1.GetString(second), "/Subtype /Form").Count);
        }

        [Fact]
        public void Implementations_Compare_ShouldWork()
        {
            var options = Options(new PdfSignatureAppearance { Text = "Zażółć gęślą jaźń" });

            var microsoft = new MicrosoftPdfSigner().Sign(TestPdf.Create(), options);
            var bouncyCastle = new BouncyCastlePdfSigner().Sign(TestPdf.Create(), options);

            Assert.Equal(microsoft.Length, bouncyCastle.Length);
            Assert.Equal(Mask(microsoft), Mask(bouncyCastle));
        }

        [Theory]
        [InlineData("Zażółć gęślą jaźń", @"(Zaz\363lc gesla jazn)")]
        [InlineData("Łódź, Gdańsk", @"(L\363dz, Gdansk)")]
        [InlineData("Café (déjà vu)", @"(Caf\351 \(d\351j\340 vu\))")]
        [InlineData("Price 5 €", @"(Price 5 \200)")]
        [InlineData("日本語 text", @"(??? text)")]
        [InlineData("“quoted” – dash", "(\"quoted\" - dash)")]
        [InlineData("a\\b", @"(a\\b)")]
        public void Text_Should_BeFoldedIntoWinAnsi(string text, string expected)
        {
            Assert.Equal(expected, PdfAppearanceWriter.Literal(PdfAppearanceWriter.Fold(text)));
        }

        [Fact]
        public void Long_Text_Should_ShrinkAndWrapInsideTheBox()
        {
            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), Options(new PdfSignatureAppearance
            {
                Width = 120,
                Height = 40,
                Text = string.Join(' ', Enumerable.Repeat("verylongwordwithoutanyspaces", 3)) + " and a long sentence that must wrap onto several lines"
            }));

            var text = Encoding.Latin1.GetString(signed);
            var size = double.Parse(Regex.Match(text, @"/F1 ([\d.]+) Tf").Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
            var lines = Regex.Matches(text, @"\) Tj T\*").Count;

            Assert.InRange(size, 4, 9);
            Assert.True(lines * size * 1.2 <= 40 - 6 + 0.001 || size == 4, $"{lines} lines of {size} pt do not fit");
            Assert.True(new MicrosoftPdfSignatureValidator().Validate(signed, TestPdf.IntegrityOnly).Single().IsValid);
        }

        [Fact]
        public void Options_Should_RejectInvalidAppearance()
        {
            var signer = new MicrosoftPdfSigner();
            var pdf = TestPdf.Create();

            Assert.Throws<ArgumentOutOfRangeException>(() => signer.Sign(pdf, Options(new PdfSignatureAppearance { PageNumber = 0 })));
            Assert.Throws<ArgumentException>(() => signer.Sign(pdf, Options(new PdfSignatureAppearance { Width = 5 })));
            Assert.Throws<ArgumentException>(() => signer.Sign(pdf, Options(new PdfSignatureAppearance { Height = double.NaN })));
            Assert.Throws<ArgumentOutOfRangeException>(() => signer.Sign(pdf, Options(new PdfSignatureAppearance { FontSize = 2 })));
        }

        private static string Mask(byte[] pdf) => ContentsRegex().Replace(Encoding.Latin1.GetString(pdf), "/Contents <>");

        [GeneratedRegex(@"/Contents <[0-9A-F]+>")]
        private static partial Regex ContentsRegex();
    }
}
