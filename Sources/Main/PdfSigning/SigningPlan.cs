using DevOnBike.Heimdall.Exceptions;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// Everything about the signed document except the bytes of the original file and the signature value:
    /// the appended update (with the <c>/ByteRange</c> filled in and a zeroed <c>/Contents</c>) and where the
    /// signature goes. The signed bytes are the original file, an optional line feed, the update before
    /// <c>/Contents</c> and the update after it.
    /// </summary>
    internal sealed record SigningPlan(PdfBytes Input, bool Newline, byte[] Tail, int ContentsOffset, int ContentsLength)
    {
        public int TotalLength => checked(Input.Length + (Newline ? 1 : 0) + Tail.Length);

        /// <summary>A buffer for the whole signed document. An array is a few bytes shorter than 2 GB.</summary>
        public MemoryStream CreateBuffer()
        {
            UnsupportedPdfException.ThrowIfTooLong(TotalLength > Array.MaxLength);

            return new MemoryStream(TotalLength);
        }
    }
}
