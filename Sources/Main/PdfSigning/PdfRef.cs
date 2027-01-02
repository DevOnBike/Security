namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>An indirect reference, such as <c>12 0 R</c>.</summary>
    internal readonly record struct PdfRef(int Number, int Generation)
    {
        public override string ToString() => $"{Number} {Generation} R";
    }
}
