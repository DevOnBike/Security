namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>One entry of a dictionary: its key with the slash, and where its value starts and ends.</summary>
    internal readonly record struct PdfEntry(string Key, int ValueStart, int ValueEnd);
}
