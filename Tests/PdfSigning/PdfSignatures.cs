using System.Text;
using System.Text.RegularExpressions;
using DevOnBike.Heimdall.PdfSigning;
using DevOnBike.Heimdall.PdfSigning.Abstractions;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>A signed document whose signature the caller makes, and the two validators to judge it.</summary>
    internal static class PdfSignatures
    {
        public static IPdfSignatureValidator[] Validators() => [new MicrosoftPdfSignatureValidator(), new BouncyCastlePdfSignatureValidator()];

        /// <summary>A small signed document with the structure that <paramref name="create"/> makes of the signed bytes.</summary>
        public static byte[] Replace(Func<byte[], byte[]> create) => Replace(TestPdf.Create(), create);

        public static byte[] Replace(byte[] document, Func<byte[], byte[]> create)
        {
            var pdf = new MicrosoftPdfSigner().Sign(document, new PdfSigningOptions { Certificate = TestCertificates.Rsa, SignatureSize = 65_536 });
            var range = Regex.Match(Encoding.Latin1.GetString(pdf), @"/ByteRange \[0 (\d+) (\d+) (\d+)\]");
            var (gapStart, gapEnd, tail) = (int.Parse(range.Groups[1].Value), int.Parse(range.Groups[2].Value), int.Parse(range.Groups[3].Value));
            var hex = Convert.ToHexString(create([.. pdf[..gapStart], .. pdf.AsSpan(gapEnd, tail)])).PadRight(gapEnd - gapStart - 2, '0');

            Assert.Equal(gapEnd - gapStart - 2, hex.Length);
            Encoding.Latin1.GetBytes(hex).CopyTo(pdf, gapStart + 1);

            return pdf;
        }
    }
}
