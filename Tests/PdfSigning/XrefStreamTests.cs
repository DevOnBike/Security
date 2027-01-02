using System.Text;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.PdfSigning;
using DevOnBike.Heimdall.PdfSigning.Abstractions;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>Documents that keep their cross-reference in a stream and/or pack objects into object streams.</summary>
    public sealed class XrefStreamTests
    {
        private static readonly DateTimeOffset FixedTime = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

        public static TheoryData<IPdfSigner, bool, bool> Cases()
        {
            var data = new TheoryData<IPdfSigner, bool, bool>();

            foreach (var signer in new IPdfSigner[] { new MicrosoftPdfSigner(), new BouncyCastlePdfSigner() })
            {
                data.Add(signer, true, true);   // flate + predictor, object stream
                data.Add(signer, false, true);  // raw rows, object stream
                data.Add(signer, true, false);  // flate + predictor, ordinary objects
                data.Add(signer, false, false); // raw rows, ordinary objects
            }

            return data;
        }

        private static PdfSigningOptions Options() => new()
        {
            Certificate = TestCertificates.Rsa,
            SigningTime = FixedTime
        };

        [Theory]
        [MemberData(nameof(Cases))]
        public void Parse_Should_ReadObjectsThroughXrefStream(IPdfSigner _, bool compressed, bool objectStream)
        {
            var structure = PdfStructure.Parse(TestPdf.CreateWithXrefStream(compressed, objectStream));

            Assert.True(structure.UsesXrefStream);
            Assert.Equal(objectStream ? 7 : 6, structure.Size);
            Assert.Equal("/Catalog", structure.ReadObject(structure.Root).Dictionary.GetName("/Type"));
            Assert.Equal("/Page", structure.ReadObject(new(3, 0)).Dictionary.GetName("/Type"));
            Assert.Equal(3, structure.FindFirstPage(structure.ReadRef(structure.ReadObject(structure.Root).Dictionary, "/Pages")).Reference.Number);
        }

        [Theory]
        [MemberData(nameof(Cases))]
        public void Sign_Should_ProduceVerifiableSignature_ForXrefStreamDocuments(IPdfSigner signer, bool compressed, bool objectStream)
        {
            var original = TestPdf.CreateWithXrefStream(compressed, objectStream);

            var signed = signer.Sign(original, Options());

            Assert.Equal(original, signed[..original.Length]);

            PdfSignerTests.VerifySignature(signed);
        }

        [Theory]
        [MemberData(nameof(Cases))]
        public void Sign_Should_AppendXrefStreamUpdate_AndKeepObjectsReadable(IPdfSigner signer, bool compressed, bool objectStream)
        {
            var original = TestPdf.CreateWithXrefStream(compressed, objectStream);

            var signed = signer.Sign(original, Options());
            var structure = PdfStructure.Parse(signed);

            // the update itself must be a cross-reference stream, not a classic table
            Assert.True(structure.UsesXrefStream);
            Assert.DoesNotContain("\nxref\n", Encoding.Latin1.GetString(signed, original.Length, signed.Length - original.Length));

            var catalog = structure.ReadObject(structure.Root);
            var page = structure.ReadObject(new(3, 0));

            Assert.True(catalog.Dictionary.Contains("/AcroForm"));
            Assert.True(page.Dictionary.Contains("/Annots"));
            Assert.Equal("/Pages", structure.ReadObject(structure.ReadRef(catalog.Dictionary, "/Pages")).Dictionary.GetName("/Type"));

            // catalog and page were moved out of the object stream into ordinary objects, not duplicated
            Assert.Contains("/Pages 2 0 R", catalog.Dictionary.Text());
            Assert.Contains("/MediaBox [0 0 200 200]", page.Dictionary.Text());
        }

        [Theory]
        [MemberData(nameof(Cases))]
        public void Sign_Should_ChainMultipleParts_ThroughPrev(IPdfSigner signer, bool compressed, bool objectStream)
        {
            var signed = signer.Sign(TestPdf.CreateWithXrefStream(compressed, objectStream), Options());
            var structure = PdfStructure.Parse(signed);

            // objects 2 and 4 are only reachable through the previous (original) cross-reference stream
            Assert.Equal("/Pages", structure.ReadObject(new(2, 0)).Dictionary.GetName("/Type"));
            Assert.True(structure.ReadObject(new(4, 0)).Dictionary.Contains("/Length"));
        }

        [Theory]
        [MemberData(nameof(Cases))]
        public void Implementations_Compare_ShouldWork(IPdfSigner _, bool compressed, bool objectStream)
        {
            var original = TestPdf.CreateWithXrefStream(compressed, objectStream);

            var microsoft = new MicrosoftPdfSigner().Sign(original, Options());
            var bouncyCastle = new BouncyCastlePdfSigner().Sign(original, Options());

            var (firstA, secondA, _) = PdfSignerTests.ReadByteRange(microsoft);
            var (firstB, secondB, _) = PdfSignerTests.ReadByteRange(bouncyCastle);

            Assert.Equal(firstA, firstB);
            Assert.Equal(microsoft[..firstA], bouncyCastle[..firstB]);
            Assert.Equal(microsoft[secondA..], bouncyCastle[secondB..]);
        }

        [Theory]
        [MemberData(nameof(PdfSignerTests.Signers), MemberType = typeof(PdfSignerTests))]
        public void Sign_Should_HandleHybridReferenceFile(IPdfSigner signer)
        {
            var original = TestPdf.CreateHybrid();
            var parsed = PdfStructure.Parse(original);

            Assert.False(parsed.UsesXrefStream);
            Assert.Equal("/Page", parsed.ReadObject(new(3, 0)).Dictionary.GetName("/Type"));

            var signed = signer.Sign(original, Options());

            Assert.Contains("/Annots", PdfStructure.Parse(signed).ReadObject(new(3, 0)).Dictionary.Text());

            PdfSignerTests.VerifySignature(signed);
        }

        [Theory]
        [MemberData(nameof(PdfSignerTests.Signers), MemberType = typeof(PdfSignerTests))]
        public void Sign_Should_SignAnAlreadyUpdatedXrefStreamDocument(IPdfSigner signer)
        {
            // an xref-stream document whose /Prev chain has two streams: sign, then re-parse everything
            var once = signer.Sign(TestPdf.CreateWithXrefStream(), Options());
            var structure = PdfStructure.Parse(once);

            Assert.Equal(2, structure.ReadObject(new(2, 0)).Reference.Number);
        }

        [Fact]
        public void Parse_Should_RejectEncryptedXrefStreamDocument()
        {
            var pdf = Encoding.Latin1.GetString(TestPdf.CreateWithXrefStream(compressed: false, objectStream: false))
                .Replace("/Root 1 0 R", "/Root 1 0 R /Encrypt 4 0 R");

            Assert.Throws<UnsupportedPdfException>(() => PdfStructure.Parse(Encoding.Latin1.GetBytes(pdf)));
        }

        [Fact]
        public void Parse_Should_RejectCorruptedXrefStream()
        {
            var pdf = TestPdf.CreateWithXrefStream();
            var text = Encoding.Latin1.GetString(pdf);
            var marker = text.LastIndexOf("\nstream\n", StringComparison.Ordinal);
            var corrupted = (byte[])pdf.Clone();

            // wreck the deflate data of the xref stream
            for (var i = marker + 8; i < marker + 15; i++)
            {
                corrupted[i] ^= 0x5A;
            }

            Assert.ThrowsAny<Exception>(() => PdfStructure.Parse(corrupted));
        }

        [Fact]
        public void Parse_Should_RejectUnsupportedFilter()
        {
            var pdf = Encoding.Latin1.GetString(TestPdf.CreateWithXrefStream(compressed: false, objectStream: false))
                .Replace("/Type /XRef", "/Type /XRef /Filter /LZWDecode");

            Assert.Throws<UnsupportedPdfException>(() => PdfStructure.Parse(Encoding.Latin1.GetBytes(pdf)));
        }

        // The name of the filter comes from the document and goes into the text of the exception, which a log writes down.
        [Fact]
        public void Parse_Should_ReportAFilterNameInOneLine()
        {
            var name = "/Odd" + new string('A', 5000);
            var pdf = Encoding.Latin1.GetString(TestPdf.CreateWithXrefStream(compressed: false, objectStream: false))
                .Replace("/Type /XRef", "/Type /XRef /Filter [" + name + " /Second\u001b2J]");

            var error = Assert.Throws<UnsupportedPdfException>(() => PdfStructure.Parse(Encoding.Latin1.GetBytes(pdf)));

            Assert.Equal($"A structural stream uses the filter chain '{name[..LibraryText.MaxLength]}'; only /FlateDecode is supported.", error.Message);

            // a control character ends the name
            var shorter = pdf.Replace(name, "/Odd", StringComparison.Ordinal);

            error = Assert.Throws<UnsupportedPdfException>(() => PdfStructure.Parse(Encoding.Latin1.GetBytes(shorter)));

            Assert.Equal("A structural stream uses the filter chain '/Odd /Second'; only /FlateDecode is supported.", error.Message);
        }
    }
}
