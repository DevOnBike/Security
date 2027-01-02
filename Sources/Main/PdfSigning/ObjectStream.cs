namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>A decoded object stream: its bytes, and the offset in them of each object, by object number.</summary>
    internal sealed record ObjectStream(PdfBytes Data, Dictionary<int, int> Offsets);
}
