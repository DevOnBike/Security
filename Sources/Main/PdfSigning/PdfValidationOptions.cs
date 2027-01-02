using System.Security.Cryptography.X509Certificates;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.Timing;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// Settings for <see cref="Abstractions.IPdfSignatureValidator"/>.
    /// </summary>
    public sealed class PdfValidationOptions
    {
        private readonly IClock _clock = new SystemClock();

        /// <summary>
        /// Build the signer certificate's chain (and the timestamp authority's) to a trusted root. On by default since
        /// 11.2.0: a signature whose certificate does not chain to <see cref="TrustedCertificates"/> (or, when that is empty,
        /// to the operating system's trust store) is reported invalid. In particular a self-signed certificate is rejected
        /// unless it is listed in <see cref="TrustedCertificates"/>.
        /// <para>
        /// Turn it off only when you check integrity alone: then <see cref="PdfSignatureInfo.IsValid"/> says that the signed
        /// bytes are unchanged and belong to the embedded certificate, and nothing about <i>who</i> signed, because anybody
        /// can make a certificate with any name.
        /// </para>
        /// </summary>
        public bool ValidateCertificateChain { get; init; } = true;

        /// <summary>
        /// Trust anchors used when <see cref="ValidateCertificateChain"/> is on. When empty the operating
        /// system's trust store is used; when given, only these certificates are trusted.
        /// <para>
        /// Every certificate listed here is a trust anchor: whatever chains to it is accepted. List the certification
        /// authorities you trust. A self-signed <i>signer</i> certificate can be listed too, but unless it carries
        /// basicConstraints <c>CA:FALSE</c> a certificate issued with its key, under any name, is then accepted as well.
        /// </para>
        /// </summary>
        public X509Certificate2Collection TrustedCertificates { get; init; } = new();

        /// <summary>
        /// Trust anchors for the certificate of a time-stamp authority, used when <see cref="ValidateCertificateChain"/> is on.
        /// When given, a time stamp is accepted only if its authority chains to one of these, and
        /// <see cref="TrustedCertificates"/> then count for signers only. When empty (the default) the authority is checked
        /// against the same anchors as the signer.
        /// <para>
        /// Give the authorities you use when <see cref="TrustedCertificates"/> holds certification authorities of your own or
        /// self-signed signer certificates. A time stamp moves the time at which the signer's certificate must be valid, so
        /// whoever can issue a time-stamp certificate under a signer's anchor can vouch for any time. Since 11.3.0 the
        /// authority's certificate must be valid at the time of verification, not at the time its token states.
        /// </para>
        /// </summary>
        public X509Certificate2Collection TrustedTimestampCertificates { get; init; } = new();

        /// <summary>
        /// Largest document, in bytes, the validator accepts. Defaults to 256 MiB. Validation holds the whole document in
        /// memory, so a caller that takes documents from untrusted parties should set this to the largest size it expects.
        /// A larger document is rejected with <see cref="MalformedPdfException"/> before it is read to the end; a value below 1
        /// is rejected with <see cref="ArgumentOutOfRangeException"/>. A value above the largest array .NET can hold
        /// (about 2 GB) counts as that size, so a document of 2 GB or more always raises <see cref="MalformedPdfException"/>.
        /// Reading from a stream that cannot tell its length needs up to about three times the document's size for a moment.
        /// </summary>
        public long MaxDocumentLength { get; init; } = PdfLimits.DefaultMaxDocumentLength;

        /// <summary>Revocation checking for the chain. Defaults to <see cref="X509RevocationMode.NoCheck"/> (no network access).</summary>
        public X509RevocationMode RevocationMode { get; init; } = X509RevocationMode.NoCheck;

        /// <summary>
        /// Time at which the chains must be valid. When not set, the signer's chain is checked at the time proven by a
        /// valid signature timestamp, otherwise now; the chain of the time-stamp authority is always checked now
        /// (since 11.3.0; before, at the time its own token stated), so a signature whose authority certificate has
        /// expired is reported invalid unless this property names a time at which it was valid.
        /// </summary>
        public DateTimeOffset? VerificationTime { get; init; }

        /// <summary>
        /// Says what "now" is when <see cref="VerificationTime"/> is not set; the clock of the system by default. Options with a
        /// clock can live as long as the application: each validation reads it again.
        /// </summary>
        public IClock Clock
        {
            get => _clock;
            init
            {
                ArgumentNullException.ThrowIfNull(value);

                _clock = value;
            }
        }

        /// <summary>
        /// Accept signatures made with a weak algorithm: a digest other than SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384
        /// or SHA3-512 (since 11.3.0 this is a list of accepted digests; before, only SHA-1, MD5, MD4 and MD2 under their
        /// usual names were refused), an RSA key below 2048 bits or an EC key below 224 bits, or a DSA key. Off by default:
        /// SHA-1 collisions are practical, so such a signature proves little. Turn it on only to read old documents.
        /// It does not turn off the bound on the work that a key can cause (since 11.3.0): an RSA key above 8192 bits or
        /// with a public exponent above 256 bits, a DSA key above 3072 bits, an EC key that does not name its curve and
        /// a key of a type that is not verified are refused with every value of this property.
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
