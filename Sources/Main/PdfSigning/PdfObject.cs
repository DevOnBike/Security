namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>An object whose value is a dictionary, with the reference that names it.</summary>
    internal sealed class PdfObject
    {
        public PdfObject(PdfRef reference, PdfDictionary dictionary)
        {
            Reference = reference;
            Dictionary = dictionary;
        }

        public PdfRef Reference { get; }

        /// <summary>
        /// The object's dictionary. Its offsets refer to <see cref="PdfDictionary.Data"/>, which is the file
        /// itself for a regular object and the decoded stream for an object stored in an object stream.
        /// </summary>
        public PdfDictionary Dictionary { get; }
    }
}
