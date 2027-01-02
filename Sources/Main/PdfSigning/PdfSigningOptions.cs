using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DevOnBike.Heimdall.PdfSigning.Abstractions;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// Settings for <see cref="Abstractions.IPdfSigner"/>.
    /// </summary>
    public sealed class PdfSigningOptions
    {
        /// <summary>Smallest accepted <see cref="SignatureSize"/>.</summary>
        public const int MinSignatureSize = 4096;

        /// <summary>Largest accepted <see cref="SignatureSize"/>.</summary>
        public const int MaxSignatureSize = 1024 * 1024;

        /// <summary>
        /// Signing certificate. Must have an accessible RSA or ECDSA private key.
        /// </summary>
        public required X509Certificate2 Certificate { get; init; }

        /// <summary>
        /// Extra certificates (intermediates, optionally the root) embedded in the signature so
        /// verifiers can build the chain offline. The chain is not built or fetched automatically.
        /// </summary>
        public X509Certificate2Collection AdditionalCertificates { get; init; } = new();

        /// <summary>Digest algorithm: SHA-256 (default), SHA-384 or SHA-512.</summary>
        public HashAlgorithmName HashAlgorithm { get; init; } = HashAlgorithmName.SHA256;

        /// <summary>Signer name shown by viewers. Defaults to the certificate's simple name.</summary>
        public string? Name { get; init; }

        /// <summary>Reason for signing (<c>/Reason</c>).</summary>
        public string? Reason { get; init; }

        /// <summary>Place of signing (<c>/Location</c>).</summary>
        public string? Location { get; init; }

        /// <summary>Contact information of the signer (<c>/ContactInfo</c>).</summary>
        public string? ContactInfo { get; init; }

        /// <summary>Signing time stored in <c>/M</c>. Defaults to the current time.</summary>
        public DateTimeOffset? SigningTime { get; init; }

        /// <summary>
        /// Name of the signature form field. When null (default) the first free name of the form
        /// <c>Signature1</c>, <c>Signature2</c>, ... is used, so documents that already carry signatures
        /// can be signed again. An explicit name that is already taken is rejected.
        /// </summary>
        public string? FieldName { get; init; }

        /// <summary>
        /// Makes the signature visible (a box with text on a page). Null (default) keeps it invisible.
        /// </summary>
        public PdfSignatureAppearance? Appearance { get; init; }

        /// <summary>
        /// Signature container: <c>adbe.pkcs7.detached</c> (default, accepted by every viewer) or
        /// <c>ETSI.CAdES.detached</c> (the sub-filter PAdES asks for). The CMS inside is identical.
        /// </summary>
        public PdfSignatureFormat Format { get; init; } = PdfSignatureFormat.Pkcs7Detached;

        /// <summary>
        /// When set, the signature is stamped by a time-stamping authority (RFC 3161) and the token is stored as an
        /// unsigned attribute: PAdES-B-T. Proves the signature existed at that time, even after the signer certificate expires.
        /// The token (with the authority's certificate) enlarges the signature: raise <see cref="SignatureSize"/> if signing fails to fit.
        /// </summary>
        public ITimestampClient? TimestampClient { get; init; }

        /// <summary>
        /// Bytes reserved for the DER-encoded signature. Raise it when embedding long certificate chains;
        /// signing fails with <see cref="InvalidOperationException"/> if the signature does not fit.
        /// </summary>
        public int SignatureSize { get; init; } = 16384;

        internal void Validate()
        {
            if (Certificate is null)
            {
                throw new ArgumentException("A signing certificate is required.", nameof(Certificate));
            }

            if (!Certificate.HasPrivateKey)
            {
                throw new ArgumentException("The signing certificate has no private key.", nameof(Certificate));
            }

            Appearance?.Validate();

            if (SignatureSize < MinSignatureSize || SignatureSize > MaxSignatureSize)
            {
                throw new ArgumentOutOfRangeException(nameof(SignatureSize), SignatureSize,
                    $"SignatureSize must be between {MinSignatureSize} and {MaxSignatureSize}.");
            }

            if (HashAlgorithm != HashAlgorithmName.SHA256
                && HashAlgorithm != HashAlgorithmName.SHA384
                && HashAlgorithm != HashAlgorithmName.SHA512)
            {
                throw new ArgumentException("Only SHA-256, SHA-384 and SHA-512 are supported.", nameof(HashAlgorithm));
            }

            if (FieldName is not null && string.IsNullOrWhiteSpace(FieldName))
            {
                throw new ArgumentException("FieldName must not be empty.", nameof(FieldName));
            }

            // a period separates the parts of a qualified field name (ISO 32000-1, 12.7.3.2), so it cannot be inside one
            if (FieldName is not null && FieldName.Contains('.'))
            {
                throw new ArgumentException("FieldName must not contain a period.", nameof(FieldName));
            }
        }
    }
}

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>The <c>/SubFilter</c> a signature is written with.</summary>
    public enum PdfSignatureFormat
    {
        /// <summary><c>adbe.pkcs7.detached</c>.</summary>
        Pkcs7Detached = 0,

        /// <summary><c>ETSI.CAdES.detached</c> (PAdES).</summary>
        CadesDetached = 1
    }
}
