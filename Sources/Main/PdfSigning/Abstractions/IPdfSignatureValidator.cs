namespace DevOnBike.Heimdall.PdfSigning.Abstractions
{
    /// <summary>
    /// Checks the digital signatures of a PDF document: that the signed byte ranges still match the
    /// signature (integrity), that the signature belongs to the embedded signer certificate, optionally
    /// that the certificate chains to a trusted root, and the signature timestamp when there is one.
    /// <para>
    /// Understands <c>adbe.pkcs7.detached</c> and <c>ETSI.CAdES.detached</c> signatures located through
    /// the document's <c>/AcroForm</c>. It does not decide whether later changes to a document with several
    /// revisions are permitted (DocMDP/FieldMDP), and it does not fetch revocation data from the document (LTV).
    /// </para>
    /// </summary>
    public interface IPdfSignatureValidator
    {
        /// <summary>
        /// Validates every signature in the PDF held in <paramref name="pdf"/>, in file order. An unsigned
        /// document yields an empty list.
        /// </summary>
        IReadOnlyList<PdfSignatureInfo> Validate(byte[] pdf, PdfValidationOptions options = null);

        /// <summary>Validates the PDF read from <paramref name="input"/> (read to the end).</summary>
        IReadOnlyList<PdfSignatureInfo> Validate(Stream input, PdfValidationOptions options = null);

        /// <summary>Validates the PDF file at <paramref name="path"/>.</summary>
        IReadOnlyList<PdfSignatureInfo> Validate(string path, PdfValidationOptions options = null);
    }
}
