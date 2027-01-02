namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>Says that it cannot seek.</summary>
    internal sealed class NonSeekableMemoryStream : MemoryStream
    {
        public override bool CanSeek => false;
    }
}
