namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>One field of a form, with what its parents give it.</summary>
    /// <param name="Name">The fully qualified name (<c>parent.child</c>); empty when no part of it is stated.</param>
    /// <param name="Type">The field type (<c>/FT</c>), its own or inherited; null when none is stated.</param>
    /// <param name="Dictionary">The dictionary of the field.</param>
    internal sealed record FormField(string Name, string? Type, PdfDictionary Dictionary);
}
