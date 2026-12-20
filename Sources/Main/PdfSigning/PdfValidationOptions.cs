using System.Security.Cryptography.X509Certificates;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// Settings for <see cref="Abstractions.IPdfSignatureValidator"/>.
    /// </summary>
    public sealed class PdfValidationOptions
    {
        /// <summary>
        /// Also build the signer certificate's chain (and the timestamp authority's). Off by default: without it
        /// only integrity and the signer binding are checked, which says nothing about <i>who</i> signed.
        /// </summary>
        public bool ValidateCertificateChain { get; init; }

        /// <summary>
        /// Trust anchors used when <see cref="ValidateCertificateChain"/> is on. When empty the operating
        /// system's trust store is used; when given, only these certificates are trusted.
        /// </summary>
        public X509Certificate2Collection TrustedCertificates { get; init; } = new();

        /// <summary>Revocation checking for the chain. Defaults to <see cref="X509RevocationMode.NoCheck"/> (no network access).</summary>
        public X509RevocationMode RevocationMode { get; init; } = X509RevocationMode.NoCheck;

        /// <summary>
        /// Time at which the chain must be valid. Defaults to the time proven by a valid signature
        /// timestamp, otherwise to now.
        /// </summary>
        public DateTimeOffset? VerificationTime { get; init; }

        /// <summary>
        /// Accept signatures made with a weak algorithm: a SHA-1/MD5 digest, an RSA key below 2048 bits or an EC key
        /// below 224 bits. Off by default: SHA-1 collisions are practical, so such a signature proves little.
        /// Turn it on only to read old documents.
        /// </summary>
        public bool AllowWeakAlgorithms { get; init; }

        /// <summary>
        /// Accept a signer certificate whose key usage or extended key usage does not allow document signing
        /// (for example a TLS server certificate). Off by default, so any publicly trusted web certificate cannot pass as a signer.
        /// </summary>
        public bool AllowAnyCertificatePurpose { get; init; }

        /// <summary>
        /// Let chain building download missing issuer certificates from the URLs inside the (untrusted) certificates (AIA).
        /// Off by default: a hostile document could otherwise make the validating server contact addresses of its choosing.
        /// Revocation checking has its own switch, <see cref="RevocationMode"/>.
        /// </summary>
        public bool AllowCertificateDownloads { get; init; }

        /// <summary>Time limit for each download chain building may do (<see cref="AllowCertificateDownloads"/> or online revocation).</summary>
        public TimeSpan UrlRetrievalTimeout { get; init; } = TimeSpan.FromSeconds(10);

        /// <summary>
        /// Accept unsigned data after the last signature. Needed for PAdES-LT/LTA files, where a validation-data (DSS)
        /// revision follows the signature; every other file should keep this off, since appended content is how a signed
        /// document is altered ("incremental save" attack). Off by default.
        /// </summary>
        public bool AllowDataAfterLastSignature { get; init; }

        /// <summary>
        /// Require that the signature itself covers the whole file, so a signature is invalid when anything, even another
        /// signature, was appended after it. By default only unsigned content after the <i>last</i> signature
        /// makes signatures invalid; a revision that a later signature covers is accepted, but the validator does not
        /// check <i>what</i> that revision changed (DocMDP/FieldMDP are not evaluated).
        /// </summary>
        public bool RequireWholeDocumentCoverage { get; init; }
    }
}
