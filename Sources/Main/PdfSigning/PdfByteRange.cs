namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// The bytes that one signature covers: the document from its first byte to <paramref name="GapStart"/>, and
    /// <paramref name="TailLength"/> bytes from <paramref name="GapEnd"/>. The gap holds the <c>/Contents</c> value.
    /// </summary>
    internal readonly record struct PdfByteRange(int GapStart, int GapEnd, int TailLength)
    {
        /// <summary>The offset behind the last byte that the signature covers.</summary>
        public long End => (long)GapEnd + TailLength;
    }
}
