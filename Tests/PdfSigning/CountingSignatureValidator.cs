using DevOnBike.Heimdall.PdfSigning;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>Counts the signatures that the shared code gives to a CMS library, and finds each of them genuine.</summary>
    internal sealed class CountingSignatureValidator : AbstractPdfSignatureValidator
    {
        public int Checks { get; private set; }

        private protected override CmsCheck CheckDetachedSignature(SignedContent content, byte[] cms)
        {
            Checks++;

            return new CmsCheck { SignatureValid = true };
        }
    }
}
