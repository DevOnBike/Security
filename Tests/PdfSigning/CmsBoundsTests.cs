using System.Security.Cryptography;
using DevOnBike.Heimdall.PdfSigning;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// The size and the number of parts that a CMS structure may have. An element of its lists can have two bytes, and both CMS
    /// libraries make objects for it: 10 MB of them took 2.8 GB of memory.
    /// </summary>
    public sealed class CmsBoundsTests
    {
        private const string TooManyParts = "has more than 10000 parts";

        /// <summary>A genuine signature with <paramref name="count"/> empty elements in the list <paramref name="where"/>.</summary>
        private static byte[] With(string where, int count, byte[] content)
        {
            byte[][] empty = [.. Enumerable.Repeat(new byte[] { 0x30, 0 }, count)];
            List<byte[]> attributes = [SignedDataForge.ContentTypeAttribute(), SignedDataForge.DigestAttribute(SHA256.HashData(content))];

            return new SignedDataForge(TestCertificates.Rsa)
            {
                Attributes = where switch
                {
                    "signed attributes" => [.. attributes, .. Enumerable.Repeat(SignedDataForge.Attribute("1.2.3"), count)],
                    "values of a signed attribute" => [.. attributes, SignedDataForge.Attribute("1.2.3", empty)],
                    _ => attributes
                },
                MoreDigestAlgorithms = where == "digest algorithms" ? empty : [],
                MoreCertificates = where == "certificates" ? empty : [],
                RevocationData = where == "revocation data" ? empty : [],
                MoreSigners = where == "signers" ? empty : [],
                UnsignedAttributes = where switch
                {
                    "unsigned attributes" => [.. Enumerable.Repeat(SignedDataForge.Attribute("1.2.3"), count)],
                    "values of an unsigned attribute" => [SignedDataForge.Attribute("1.2.3", empty)],
                    _ => []
                }
            }.Create(content);
        }

        [Theory]
        [InlineData("digest algorithms")]
        [InlineData("certificates")]
        [InlineData("revocation data")]
        [InlineData("signers")]
        [InlineData("signed attributes")]
        [InlineData("values of a signed attribute")]
        [InlineData("unsigned attributes")]
        [InlineData("values of an unsigned attribute")]
        public void EachList_Should_HaveALimit(string where)
        {
            Assert.Null(CmsBounds.Error(With(where, 2_000, [1]), "It", new PdfSignatureBudget(0)));
            Assert.Contains(TooManyParts, CmsBounds.Error(With(where, PdfLimits.MaxCmsParts, [1]), "It", new PdfSignatureBudget(0)), StringComparison.Ordinal);
        }

        [Fact]
        public void AStructure_Should_HaveAMaximumLength()
        {
            var largest = With("", 0, [1]);

            // bytes behind the structure count too: the decoder of a library gets them
            Array.Resize(ref largest, PdfLimits.MaxCmsLength);

            Assert.Null(CmsBounds.Error(largest, "It", new PdfSignatureBudget(2L * PdfLimits.MaxCmsLength))); // a document is longer than twice its structure

            Array.Resize(ref largest, PdfLimits.MaxCmsLength + 1);

            Assert.Equal("It has 16777217 bytes (at most 16777216 are read).", CmsBounds.Error(largest, "It", new PdfSignatureBudget(0)));
        }

        [Theory]
        [InlineData("")]
        [InlineData("00")]
        [InlineData("3000")]
        [InlineData("3080")]
        [InlineData("300B06092A864886F70D010702")]
        [InlineData("300F06092A864886F70D010702A0023080")]
        public void SomethingElse_Should_BeUnreadable(string hex) =>
            Assert.Equal("It is not a readable CMS structure.", CmsBounds.Error(Convert.FromHexString(hex), "It", new PdfSignatureBudget(0)));

        [Fact]
        public void BothValidators_Should_RefuseASignatureWithTooManyParts_BeforeTheirLibraryGetsIt()
        {
            foreach (var validator in PdfSignatures.Validators())
            {
                var control = PdfSignatures.Replace(content => With("certificates", 0, content));
                var refused = PdfSignatures.Replace(content => With("certificates", PdfLimits.MaxCmsParts, content));

                Assert.True(Assert.Single(validator.Validate(control, TestPdf.IntegrityOnly)).IsValid);

                var result = Assert.Single(validator.Validate(refused, TestPdf.IntegrityOnly));

                Assert.False(result.IntegrityValid);
                Assert.Contains($"The CMS signature {TooManyParts}", Assert.Single(result.Errors), StringComparison.Ordinal);
            }
        }

        [Fact]
        public void BothValidators_Should_RefuseATokenWithTooManyParts_BeforeTheirLibraryGetsIt()
        {
            var pdf = PdfSignatures.Replace(content => new SignedDataForge(TestCertificates.Rsa)
            {
                Attributes = [SignedDataForge.ContentTypeAttribute(), SignedDataForge.DigestAttribute(SHA256.HashData(content))],
                UnsignedAttributes = [SignedDataForge.Attribute("1.2.840.113549.1.9.16.2.14", With("certificates", PdfLimits.MaxCmsParts, [1]))]
            }.Create(content));

            foreach (var validator in PdfSignatures.Validators())
            {
                var result = Assert.Single(validator.Validate(pdf, TestPdf.IntegrityOnly));

                Assert.True(result.IntegrityValid); // the signature itself is genuine
                Assert.False(result.Timestamp!.IsValid);
                Assert.Contains($"The timestamp token {TooManyParts}", result.Timestamp.Error, StringComparison.Ordinal);
            }
        }
    }
}
