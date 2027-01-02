using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.PdfSigning.Abstractions;
using DevOnBike.Heimdall.Timing;
using Microsoft.AspNetCore.DataProtection;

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

        private readonly IClock _clock = new SystemClock();

        /// <summary>
        /// Signing certificate, with an RSA or an EC key. It must have an accessible private key, or
        /// <see cref="PrivateKey"/> must supply it.
        /// </summary>
        public required X509Certificate2 Certificate { get; init; }

        /// <summary>
        /// The private key of <see cref="Certificate"/> as a secret, for example a <see cref="Primitives.SealedSecret"/>:
        /// an unencrypted PKCS#8 PrivateKeyInfo (DER), RSA or EC. Null (default) takes the private key of the certificate.
        /// <para>
        /// Use it when the application keeps the key between two signatures and a dump of the process must not hold it.
        /// The certificate then needs its public part only, and a private key that it has is not used. The key is read one
        /// time for each signature, and not while a time-stamping authority is asked. During the signature the key is in
        /// the memory of the platform.
        /// </para>
        /// <para>
        /// The purpose holds for an RSA key with <see cref="MicrosoftPdfSigner"/> on Windows. On Linux, OpenSSL leaves
        /// copies in the memory that it releases, unless a setting of glibc overwrites that memory. An EC key can leave a
        /// copy on Windows too, and <see cref="BouncyCastlePdfSigner"/> leaves copies of each key in objects of Bouncy
        /// Castle, which nobody wipes. The guide of the library has the measurements and the setting.
        /// </para>
        /// <para>
        /// A secret that is not the private key of the certificate raises <see cref="ArgumentException"/>, after the
        /// signer has started to write its output. An EC key must name its curve; curve parameters in place of the name
        /// are refused. A certificate whose key is neither RSA nor ECDSA raises <see cref="UnsupportedAlgorithmException"/>, and a
        /// secret that cannot be read keeps its own exception, for example <see cref="ObjectDisposedException"/>. A key in
        /// the key store of the system or in a hardware token cannot be given here: use the certificate alone.
        /// </para>
        /// </summary>
        public ISecret? PrivateKey { get; init; }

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

        /// <summary>Signing time stored in <c>/M</c>. Defaults to the time of <see cref="Clock"/>.</summary>
        public DateTimeOffset? SigningTime { get; init; }

        /// <summary>
        /// Gives the signing time when <see cref="SigningTime"/> is not set; the clock of the system by default. It is the
        /// statement of the signer and no proof: a time stamp (<see cref="TimestampClient"/>) is one.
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
        /// signing fails with <see cref="PdfSignatureSizeException"/> if the signature does not fit.
        /// </summary>
        public int SignatureSize { get; init; } = 16384;

        internal void Validate()
        {
            if (Certificate is null)
            {
                throw new ArgumentException("A signing certificate is required.", nameof(Certificate));
            }

            if (PrivateKey is null && !Certificate.HasPrivateKey)
            {
                throw new ArgumentException("The signing certificate has no private key, and PrivateKey is not set.", nameof(Certificate));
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
}
