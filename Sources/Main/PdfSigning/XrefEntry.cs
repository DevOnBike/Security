namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// One entry of a cross-reference table or stream. For an object in use, <c>Field2</c> is its offset and <c>Field3</c> its
    /// generation; for an object in an object stream, they are the number of that stream and the index in it.
    /// </summary>
    internal readonly record struct XrefEntry(int Kind, long Field2, int Field3);
}
