namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>An object whose value is an array; offsets refer to <see cref="Data"/>.</summary>
    internal sealed record PdfArrayObject(PdfRef Reference, PdfBytes Data, int Start, int End);
}
