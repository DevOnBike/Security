using System.Security.Cryptography.X509Certificates;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>Outcome of verifying one signature of a PDF (see <see cref="Abstractions.IPdfSignatureValidator"/>).</summary>
    public sealed class PdfSignatureInfo
    {
        /// <summary>Fully qualified name of the signature form field.</summary>
        public string FieldName { get; init; } = null!; // every result of a validator has it; the type does not require it

        /// <summary>The <c>/SubFilter</c>, for example <c>/adbe.pkcs7.detached</c> or <c>/ETSI.CAdES.detached</c>.</summary>
        public string? SubFilter { get; init; }

        /// <summary>Signer name stored in <c>/Name</c> (not authenticated).</summary>
        public string? SignerName { get; init; }

        /// <summary>Reason stored in <c>/Reason</c> (not authenticated).</summary>
        public string? Reason { get; init; }

        /// <summary>Location stored in <c>/Location</c> (not authenticated).</summary>
        public string? Location { get; init; }

        /// <summary>Signing time claimed in <c>/M</c> (not authenticated; use <see cref="Timestamp"/> for proof of time).</summary>
        public DateTimeOffset? ClaimedSigningTime { get; init; }

        /// <summary>The signer's certificate from the signature, or null when it is missing.</summary>
        public X509Certificate2? SignerCertificate { get; init; }

        /// <summary>
        /// True when the signed byte ranges match the signature and the signature was made with the key of
        /// <see cref="SignerCertificate"/> (including the <c>signingCertificate(V2)</c> binding when present).
        /// </summary>
        public bool IntegrityValid { get; init; }

        /// <summary>
        /// True when the signature covers the file up to its end. False for every signature but the last one of a
        /// document with several revisions, and for a file that gained bytes after it was signed.
        /// </summary>
        public bool CoversWholeDocument { get; init; }

        /// <summary>Length of the file prefix the signature covers (end of its last byte range).</summary>
        public long SignedLength { get; init; }

        /// <summary>Result of the certificate chain check; null when <see cref="PdfValidationOptions.ValidateCertificateChain"/> was off.</summary>
        public bool? CertificateChainValid { get; init; }

        /// <summary>The signature timestamp (RFC 3161), or null when the signature has none.</summary>
        public PdfTimestampInfo? Timestamp { get; init; }

        /// <summary>Everything that went wrong, in plain words; empty when <see cref="IsValid"/> is true.</summary>
        public IReadOnlyList<string> Errors { get; init; } = [];

        /// <summary>
        /// Integrity holds, the algorithms and the certificate purpose are acceptable, the chain (when requested) and the
        /// timestamp (when present) are valid, and no unsigned content follows the last signature of the document.
        /// A signature followed by another signature is still valid; whether that later revision changed something
        /// the earlier signer did not approve is not evaluated (see <see cref="CoversWholeDocument"/>
        /// and <see cref="PdfValidationOptions.RequireWholeDocumentCoverage"/>).
        /// </summary>
        public bool IsValid { get; init; }
    }

    /// <summary>A verified RFC 3161 signature timestamp.</summary>
    public sealed class PdfTimestampInfo
    {
        /// <summary>Time asserted by the timestamp authority.</summary>
        public DateTimeOffset Time { get; init; }

        /// <summary>The timestamp's signature is valid and its message imprint matches the signature it stamps.</summary>
        public bool IsValid { get; init; }

        /// <summary>The authority's certificate, or null when it is not embedded.</summary>
        public X509Certificate2? Certificate { get; init; }

        /// <summary>
        /// Chain check of the authority's certificate, at the time of verification and against
        /// <see cref="PdfValidationOptions.TrustedTimestampCertificates"/> when those are given; null when chain validation was off.
        /// </summary>
        public bool? CertificateChainValid { get; init; }

        /// <summary>Why the timestamp is invalid, or null.</summary>
        public string? Error { get; init; }
    }
}
