namespace DevOnBike.Heimdall.PdfSigning.Abstractions
{
    /// <summary>
    /// Checks the digital signatures of a PDF document: that the signed byte ranges still match the
    /// signature (integrity), that the signature belongs to the embedded signer certificate, that the
    /// certificate chains to a trusted root (<see cref="PdfValidationOptions.ValidateCertificateChain"/>, on by
    /// default since 11.2.0), and the signature timestamp when there is one.
    /// <para>
    /// Understands <c>adbe.pkcs7.detached</c> and <c>ETSI.CAdES.detached</c> signatures located through
    /// the document's <c>/AcroForm</c>. It does not decide whether later changes to a document with several
    /// revisions are permitted (DocMDP/FieldMDP), and it does not fetch revocation data from the document (LTV).
    /// </para>
    /// <para>
    /// The document is held in memory while it is validated. <see cref="PdfValidationOptions.MaxDocumentLength"/>
    /// (256 MiB by default) bounds its size for all three overloads; a larger document raises <see cref="FormatException"/>.
    /// </para>
    /// </summary>
    public interface IPdfSignatureValidator
    {
        /// <summary>
        /// Validates every signature in the PDF held in <paramref name="pdf"/>, in file order. An unsigned
        /// document yields an empty list.
        /// </summary>
        IReadOnlyList<PdfSignatureInfo> Validate(byte[] pdf, PdfValidationOptions options = null);

        /// <summary>
        /// Validates the PDF read from <paramref name="input"/>. The stream is read to its end, or until it has given
        /// more than <see cref="PdfValidationOptions.MaxDocumentLength"/> bytes.
        /// </summary>
        IReadOnlyList<PdfSignatureInfo> Validate(Stream input, PdfValidationOptions options = null);

        /// <summary>Validates the PDF file at <paramref name="path"/>.</summary>
        IReadOnlyList<PdfSignatureInfo> Validate(string path, PdfValidationOptions options = null);
    }
}
