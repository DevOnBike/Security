using System.Text;
using System.Text.RegularExpressions;
using DevOnBike.Heimdall.PdfSigning;
using DevOnBike.Heimdall.PdfSigning.Abstractions;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>Signing documents that already have form fields or signatures.</summary>
    public sealed partial class AcroFormTests
    {
        private static readonly DateTimeOffset FixedTime = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

        public static TheoryData<IPdfSigner> Signers() => new() { new MicrosoftPdfSigner(), new BouncyCastlePdfSigner() };

        private static PdfSigningOptions Options(string fieldName = null) => new()
        {
            Certificate = TestCertificates.Rsa,
            SigningTime = FixedTime,
            FieldName = fieldName
        };

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_AddSecondSignature_AndKeepBothValid(IPdfSigner signer)
        {
            var first = signer.Sign(TestPdf.Create(), Options());
            var second = signer.Sign(first, Options());

            Assert.Equal(first, second[..first.Length]);

            var signatures = VerifyAllSignatures(second);

            Assert.Equal(2, signatures);
            Assert.Equal(["Signature1", "Signature2"], FieldNames(second));

            // the first signature still covers exactly the original signed bytes, not the second update
            var ranges = ByteRangeRegex().Matches(Encoding.Latin1.GetString(second));

            Assert.Equal(first.Length, int.Parse(ranges[0].Groups[3].Value) + int.Parse(ranges[0].Groups[4].Value));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_AddThirdSignature(IPdfSigner signer)
        {
            var signed = signer.Sign(signer.Sign(signer.Sign(TestPdf.Create(), Options()), Options()), Options());

            Assert.Equal(3, VerifyAllSignatures(signed));
            Assert.Equal(["Signature1", "Signature2", "Signature3"], FieldNames(signed));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_AddSecondSignature_ToXrefStreamDocument(IPdfSigner signer)
        {
            var signed = signer.Sign(signer.Sign(TestPdf.CreateWithXrefStream(), Options()), Options());

            Assert.Equal(2, VerifyAllSignatures(signed));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_ExtendExistingDirectAcroForm_AndRaiseSigFlags(IPdfSigner signer)
        {
            var original = TestPdf.Create(catalogExtras: "/AcroForm << /Fields [] /SigFlags 1 /DA (/Helv 0 Tf) >>");

            var signed = signer.Sign(original, Options());
            var structure = PdfStructure.Parse(signed);
            var catalog = structure.ReadObject(structure.Root).Dictionary.Text();

            Assert.Contains("/SigFlags 3", catalog);
            Assert.Contains("/DA (/Helv 0 Tf)", catalog);
            Assert.Matches(@"/Fields \[\s*6 0 R\s*\]", catalog);
            Assert.Equal(1, VerifyAllSignatures(signed));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_AddSigFlags_WhenMissing(IPdfSigner signer)
        {
            var signed = signer.Sign(TestPdf.Create(catalogExtras: "/AcroForm << /Fields [] >>"), Options());

            Assert.Contains("/SigFlags 3", PdfStructure.Parse(signed).ReadObject(new(1, 0)).Dictionary.Text());
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_AddFieldsEntry_WhenAcroFormHasNone(IPdfSigner signer)
        {
            var signed = signer.Sign(TestPdf.Create(catalogExtras: "/AcroForm << /NeedAppearances true >>"), Options());

            var catalog = PdfStructure.Parse(signed).ReadObject(new(1, 0)).Dictionary.Text();

            Assert.Contains("/NeedAppearances true", catalog);
            Assert.Matches(@"/Fields \[6 0 R\]", catalog);
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_RewriteIndirectAcroFormFieldsAndAnnots(IPdfSigner signer)
        {
            // 5: AcroForm, 6: its /Fields array, 7: an existing text field, 8: the page's /Annots array
            var original = TestPdf.Create(
                "/Annots 8 0 R",
                "/AcroForm 5 0 R",
                "",
                "<< /Fields 6 0 R /SigFlags 0 >>",
                "[7 0 R]",
                "<< /FT /Tx /T (Name) /Subtype /Widget /Rect [10 10 90 30] /P 3 0 R >>",
                "[7 0 R]");

            var signed = signer.Sign(original, Options());
            var structure = PdfStructure.Parse(signed);

            var acroForm = structure.ReadObject(new(5, 0)).Dictionary.Text();
            var fields = structure.ReadArrayObject(new(6, 0));
            var annots = structure.ReadArrayObject(new(8, 0));

            Assert.Contains("/SigFlags 3", acroForm);
            Assert.Matches(@"\[7 0 R\s+10 0 R\s*\]", Encoding.Latin1.GetString(fields.Data, fields.Start, fields.End - fields.Start));
            Assert.Matches(@"\[7 0 R\s+10 0 R\s*\]", Encoding.Latin1.GetString(annots.Data, annots.Start, annots.End - annots.Start));

            // the catalog and page themselves did not need to change their entries
            Assert.DoesNotContain("/Annots 8 0 R /Annots", structure.ReadObject(new(3, 0)).Dictionary.Text());
            Assert.Equal(1, VerifyAllSignatures(signed));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_ChooseFreeFieldName_WhenSignatureOneExists(IPdfSigner signer)
        {
            var original = TestPdf.Create(
                "",
                "/AcroForm << /Fields [5 0 R] >>",
                "",
                "<< /FT /Tx /T (Signature1) /Subtype /Widget /Rect [0 0 0 0] >>");

            var signed = signer.Sign(original, Options());

            Assert.Contains("/T (Signature2)", Encoding.Latin1.GetString(signed));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_SeeNestedFieldNames(IPdfSigner signer)
        {
            // fully qualified "form.Signature1" does not collide with the plain name, "Signature1" parent does
            var original = TestPdf.Create(
                "",
                "/AcroForm << /Fields [5 0 R] >>",
                "",
                "<< /T (Signature1) /Kids [6 0 R] >>",
                "<< /T (Child) /Parent 5 0 R /Subtype /Widget >>");

            var signed = signer.Sign(original, Options());

            Assert.Contains("/T (Signature2)", Encoding.Latin1.GetString(signed));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_RejectExplicitFieldNameThatExists(IPdfSigner signer)
        {
            var signed = signer.Sign(TestPdf.Create(), Options());

            Assert.Throws<ArgumentException>(() => signer.Sign(signed, Options("Signature1")));
            Assert.Equal(2, VerifyAllSignatures(signer.Sign(signed, Options("Approval"))));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_RefuseDocumentCertifiedWithoutChangesAllowed(IPdfSigner signer)
        {
            const string certification = "<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached " +
                "/Reference [<< /Type /SigRef /TransformMethod /DocMDP /TransformParams << /Type /TransformParams /P {0} /V /1.2 >> >>] >>";

            var noChanges = TestPdf.Create("", "/Perms << /DocMDP 5 0 R >>", "", string.Format(certification, 1));
            var formFilling = TestPdf.Create("", "/Perms << /DocMDP 5 0 R >>", "", string.Format(certification, 2));

            Assert.Throws<NotSupportedException>(() => signer.Sign(noChanges, Options()));
            Assert.Equal(1, VerifyAllSignatures(signer.Sign(formFilling, Options())));
        }

        [Fact]
        public void Implementations_Compare_ShouldWork()
        {
            var original = TestPdf.Create(
                "/Annots 8 0 R",
                "/AcroForm 5 0 R",
                "",
                "<< /Fields 6 0 R /SigFlags 0 >>",
                "[7 0 R]",
                "<< /FT /Tx /T (Name) /Subtype /Widget /Rect [10 10 90 30] /P 3 0 R >>",
                "[7 0 R]");

            var microsoft = new MicrosoftPdfSigner();
            var bouncyCastle = new BouncyCastlePdfSigner();

            var a = microsoft.Sign(microsoft.Sign(original, Options()), Options());
            var b = bouncyCastle.Sign(bouncyCastle.Sign(original, Options()), Options());

            Assert.Equal(a.Length, b.Length);
            Assert.Equal(Mask(a), Mask(b));
        }

        /// <summary>Blanks the <c>/Contents</c> hex strings, the only place the two implementations may differ.</summary>
        private static string Mask(byte[] pdf) => ContentsRegex().Replace(Encoding.Latin1.GetString(pdf), "/Contents <>");

        private static List<string> FieldNames(byte[] pdf) =>
            [.. Regex.Matches(Encoding.Latin1.GetString(pdf), @"/Subtype /Widget /FT /Sig[^>]*?/T \((\w+)\)").Select(m => m.Groups[1].Value)];

        /// <summary>Checks the CMS of every <c>/ByteRange</c> in the file against its own byte ranges.</summary>
        private static int VerifyAllSignatures(byte[] pdf)
        {
            var text = Encoding.Latin1.GetString(pdf);
            var count = 0;

            foreach (Match match in ByteRangeRegex().Matches(text))
            {
                var first = int.Parse(match.Groups[2].Value);
                var secondStart = int.Parse(match.Groups[3].Value);
                var secondLength = int.Parse(match.Groups[4].Value);

                var padded = Convert.FromHexString(text.Substring(first + 1, secondStart - first - 2));

                System.Formats.Asn1.AsnDecoder.ReadEncodedValue(padded, System.Formats.Asn1.AsnEncodingRules.BER, out _, out _, out var length);

                var content = new byte[first + secondLength];

                Buffer.BlockCopy(pdf, 0, content, 0, first);
                Buffer.BlockCopy(pdf, secondStart, content, first, secondLength);

                var cms = new System.Security.Cryptography.Pkcs.SignedCms(new System.Security.Cryptography.Pkcs.ContentInfo(content), detached: true);

                cms.Decode(padded[..length]);
                cms.CheckSignature(verifySignatureOnly: true);

                count++;
            }

            return count;
        }

        [GeneratedRegex(@"/ByteRange \[(\d+) (\d+) (\d+) (\d+)\]")]
        private static partial Regex ByteRangeRegex();

        [GeneratedRegex(@"/Contents <[0-9A-F]+>")]
        private static partial Regex ContentsRegex();
    }
}
