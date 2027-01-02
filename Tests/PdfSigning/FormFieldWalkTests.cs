using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.PdfSigning;
using DevOnBike.Heimdall.PdfSigning.Abstractions;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// Which fields of a form the parser finds. It stopped after 10,000 fields and below 16 levels and said nothing, so a
    /// validator answered "no signatures" for a signed document, and a signer could give a new field a name that was taken.
    /// Now it reads all fields, or it refuses the document.
    /// </summary>
    public sealed class FormFieldWalkTests
    {
        private static PdfSigningOptions Options => new() { Certificate = TestCertificates.Rsa };

        public static TheoryData<IPdfSignatureValidator> Validators() => [new MicrosoftPdfSignatureValidator(), new BouncyCastlePdfSignatureValidator()];

        private static string References(int first, int count) => string.Join(' ', Enumerable.Range(first, count).Select(i => $"{i} 0 R"));

        private static byte[] WithForm(string fields, params string[] objects) =>
            TestPdf.Create(catalogExtras: $"/AcroForm << /Fields [{fields}] >>", extraObjects: objects);

        /// <summary>A form with many fields, whose signer then adds the last one.</summary>
        private static byte[] SignedBehind(int fields) =>
            new MicrosoftPdfSigner().Sign(WithForm(References(5, fields), [.. Enumerable.Range(0, fields).Select(i => $"<< /FT /Tx /T (f{i}) >>")]), Options);

        [Theory]
        [MemberData(nameof(Validators))]
        public void ASignatureBehindManyFields_Should_BeFound(IPdfSignatureValidator validator)
        {
            var signature = Assert.Single(validator.Validate(SignedBehind(20_000), TestPdf.IntegrityOnly));

            Assert.True(signature.IsValid, string.Join("; ", signature.Errors));
        }

        [Theory]
        [InlineData(15)]
        [InlineData(17)]
        [InlineData(5_000)]
        public void ASignatureInADeepForm_Should_BeFound(int levels)
        {
            // each field is the one kid of the field before it; only the first has a name, and the last is the signature
            var objects = Enumerable.Range(0, levels).Select(i => $"<< {(i == 0 ? "/T (deep)" : "")} /Kids [{6 + i} 0 R] >>").ToList();

            objects.Add("<< /FT /Sig /V << /Type /Sig /Filter /Adobe.PPKLite >> >>");

            var found = new MicrosoftPdfSignatureValidator().Validate(WithForm("5 0 R", [.. objects]));

            Assert.Equal("deep", Assert.Single(found).FieldName);
        }

        [Fact]
        public void TheFields_Should_BeReadInDocumentOrder_WithWhatTheirParentsGiveThem()
        {
            const string signature = "/V << /Type /Sig >>";

            // 5: a parent with the kids 7 and 8; 6: a field of its own; 7: a parent with the kid 9
            var found = new MicrosoftPdfSignatureValidator().Validate(WithForm("5 0 R 6 0 R",
                "<< /T (a) /FT /Sig /Kids [7 0 R 8 0 R] >>",
                $"<< /T (b) /FT /Sig {signature} >>",
                "<< /T (c) /Kids [9 0 R] >>",
                $"<< /T (d) {signature} >>",
                $"<< /T (e) {signature} >>"));

            Assert.Equal(["a.c.e", "a.d", "b"], found.Select(x => x.FieldName));
        }

        [Theory]
        [InlineData(20_000)]
        public void ANameBehindManyFields_Should_BeTaken(int fields)
        {
            var objects = Enumerable.Range(0, fields).Select(i => $"<< /FT /Tx /T (f{i}) >>").ToList();

            objects[^1] = "<< /FT /Tx /T (Signature1) >>";

            var pdf = WithForm(References(5, fields), [.. objects]);
            var signed = new BouncyCastlePdfSigner().Sign(pdf, Options);

            Assert.Equal("Signature2", Assert.Single(new BouncyCastlePdfSignatureValidator().Validate(signed, TestPdf.IntegrityOnly)).FieldName);
            Assert.Throws<ArgumentException>(() => new MicrosoftPdfSigner().Sign(pdf, new PdfSigningOptions { Certificate = TestCertificates.Rsa, FieldName = "Signature1" }));
        }

        [Fact]
        public void ALongNameThatIsTaken_Should_BeRefusedForANewField()
        {
            // the signer keeps no name that is longer than each name that it looks for
            var name = new string('n', 500);
            var pdf = WithForm("5 0 R", $"<< /FT /Tx /T ({name}) >>");

            Assert.Throws<ArgumentException>(() => new MicrosoftPdfSigner().Sign(pdf, new PdfSigningOptions { Certificate = TestCertificates.Rsa, FieldName = name }));
        }

        // 500,001 references to one object: each is a step of the walk that reads few bytes, so only the count stops it
        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void AFormWithMoreFieldsThanTheLimit_Should_BeRefused(bool inTheForm)
        {
            byte[] Form(int count)
            {
                var references = string.Concat(Enumerable.Repeat("6 0 R ", count));

                return inTheForm
                    ? WithForm(references, "<< >>", "<< /FT /Tx /T (x) >>")
                    : WithForm("5 0 R", $"<< /T (p) /Kids [{references}] >>", "<< /FT /Tx /T (x) >>");
            }

            var largest = Form(PdfLimits.MaxFormFields - (inTheForm ? 0 : 1));
            var tooLarge = Form(PdfLimits.MaxFormFields + (inTheForm ? 1 : 0));

            Assert.Empty(new MicrosoftPdfSignatureValidator().Validate(largest));
            Assert.Contains("500000 fields", Assert.Throws<MalformedPdfException>(() => new MicrosoftPdfSignatureValidator().Validate(tooLarge)).Message, StringComparison.Ordinal);
            Assert.Contains("500000 fields", Assert.Throws<MalformedPdfException>(() => new MicrosoftPdfSigner().Sign(tooLarge, Options)).Message, StringComparison.Ordinal);
        }

        // a field whose /V and /Kids cannot be read costs the walk two exceptions and few bytes
        [Theory]
        [InlineData(1_000, false)]
        [InlineData(40_000, true)]
        public void DamagedFields_Should_CountForTheDocument(int fields, bool refused)
        {
            var pdf = WithForm(References(5, fields), [.. Enumerable.Repeat("<</FT/Sig/V 999999 0 R/Kids 999999 0 R>>", fields)]);

            if (refused)
            {
                Assert.Contains("many times", Assert.Throws<MalformedPdfException>(() => new MicrosoftPdfSignatureValidator().Validate(pdf)).Message, StringComparison.Ordinal);
            }
            else
            {
                Assert.Empty(new MicrosoftPdfSignatureValidator().Validate(pdf));
            }
        }

        [Fact]
        public void TheWalk_Should_StopAtTheFirstSignatureAboveTheLimit()
        {
            // the field behind the limit is a parent with more kids than a form may have: a walk that counts at its end gets there
            var objects = Enumerable.Range(0, PdfLimits.MaxSignatures + 1).Select(i => $"<< /FT /Sig /T (s{i}) /V << /Type /Sig >> >>").ToList();

            objects.Add($"<< /Kids [{string.Concat(Enumerable.Repeat("5 0 R ", PdfLimits.MaxFormFields))}] >>");

            var refused = Assert.Throws<MalformedPdfException>(() => new MicrosoftPdfSignatureValidator().Validate(WithForm(References(5, objects.Count), [.. objects])));

            Assert.Contains("100 signatures", refused.Message, StringComparison.Ordinal);
        }
    }
}
