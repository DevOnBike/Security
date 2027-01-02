using DevOnBike.Heimdall.Exceptions;

namespace DevOnBike.Heimdall.PdfSigning.Abstractions
{
    /// <summary>
    /// Adds a PAdES-B-B style digital signature to a PDF
    /// document as an incremental update: the original bytes are left untouched and the signature
    /// is appended, so the result is the original file plus a signed tail.
    /// <para>
    /// By default the signature is invisible and written as <c>adbe.pkcs7.detached</c>.
    /// <see cref="PdfSigningOptions.Appearance"/> makes it visible, <see cref="PdfSigningOptions.Format"/> selects
    /// <c>ETSI.CAdES.detached</c>, and <see cref="PdfSigningOptions.TimestampClient"/> adds an RFC 3161 timestamp (PAdES-B-T).
    /// </para>
    /// <para>
    /// Signing must be the <b>last</b> operation on a document. Any later rewrite (qpdf, merge,
    /// linearize, re-encrypt) invalidates the signature.
    /// </para>
    /// <para>
    /// Unencrypted documents are supported with a classic cross-reference table, a cross-reference
    /// stream, object streams or a hybrid-reference file (the update uses the same form). Documents that already have form fields or
    /// signatures can be signed again; encrypted and DocMDP-level-1 certified documents raise <see cref="UnsupportedPdfException"/>.
    /// </para>
    /// <para>
    /// The signer signs the bytes it is given and shows nothing. An application that lets a person sign must show that
    /// person the document first; what the document displays, and whether it can display something else later
    /// (scripts, external content), is not examined here.
    /// </para>
    /// <para>
    /// A document that cannot be read raises <see cref="MalformedPdfException"/>. Options that cannot be used, including a
    /// field name the document already has, raise <see cref="ArgumentException"/>. A signature larger than
    /// <see cref="PdfSigningOptions.SignatureSize"/> raises <see cref="PdfSignatureSizeException"/>. Documents are
    /// limited to 2 GB. <c>MicrosoftPdfSigner</c> and <c>BouncyCastlePdfSigner</c> write the same document except for the
    /// signature value itself.
    /// </para>
    /// </summary>
    public interface IPdfSigner
    {
        /// <summary>
        /// Signs the PDF in <paramref name="input"/> and writes the signed document to <paramref name="output"/>.
        /// The input is read to the end; <paramref name="input"/> and <paramref name="output"/> must be different streams.
        /// If signing fails half-way (for example the certificate cannot sign), <paramref name="output"/> may already
        /// hold a partial document: discard it. The path overload does not have this problem.
        /// </summary>
        void Sign(Stream input, Stream output, PdfSigningOptions options);

        /// <summary>
        /// Signs the PDF file at <paramref name="inputPath"/> and writes the result to <paramref name="outputPath"/>.
        /// The result is written to a temporary file first and moved into place, so the output
        /// may be the same path as the input (signing in place) without risking the original on failure.
        /// </summary>
        void Sign(string inputPath, string outputPath, PdfSigningOptions options);

        /// <summary>
        /// Signs the PDF held in <paramref name="pdf"/> and returns the signed document.
        /// </summary>
        byte[] Sign(byte[] pdf, PdfSigningOptions options);

        /// <summary>
        /// Asynchronous variant of <see cref="Sign(byte[], PdfSigningOptions)"/>. Only the timestamp request
        /// (<see cref="PdfSigningOptions.TimestampClient"/>) is truly asynchronous; the rest is CPU work.
        /// </summary>
        Task<byte[]> SignAsync(byte[] pdf, PdfSigningOptions options, CancellationToken cancellationToken = default);

        /// <summary>
        /// Asynchronous variant of <see cref="Sign(Stream, Stream, PdfSigningOptions)"/>.
        /// </summary>
        Task SignAsync(Stream input, Stream output, PdfSigningOptions options, CancellationToken cancellationToken = default);

        /// <summary>
        /// Asynchronous variant of <see cref="Sign(string, string, PdfSigningOptions)"/>.
        /// </summary>
        Task SignAsync(string inputPath, string outputPath, PdfSigningOptions options, CancellationToken cancellationToken = default);
    }
}
