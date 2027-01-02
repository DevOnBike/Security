using System.Security.Cryptography;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>The content of one detached signature: the bytes of <paramref name="range"/> in <paramref name="document"/>.</summary>
    internal sealed class SignedContent(SignedDocument document, PdfByteRange range)
    {
        public SignedDocument Document { get; } = document;

        /// <summary>
        /// The digest of the content for the digest algorithm <paramref name="oid"/>; null when it is not made here (a name that
        /// only a library knows, or an algorithm that the platform does not have). Then the library gets <see cref="Copy"/>.
        /// </summary>
        public byte[]? Digest(string? oid) => Algorithm(oid) is { } algorithm ? Document.Digest(algorithm, range) : null;

        /// <summary>A copy of the content for a library that digests it with the algorithm <paramref name="oid"/>.</summary>
        public byte[] Copy(string? oid) => Document.Copy(range, SignerAlgorithms.IsFastDigest(oid) ? PdfLimits.WorkPerCopiedByte : PdfLimits.WorkPerSlowlyDigestedByte);

        private static HashAlgorithmName? Algorithm(string? oid) => oid switch
        {
            PdfSigningAttributes.Sha256Oid => HashAlgorithmName.SHA256,
            PdfSigningAttributes.Sha384Oid => HashAlgorithmName.SHA384,
            PdfSigningAttributes.Sha512Oid => HashAlgorithmName.SHA512,
            "2.16.840.1.101.3.4.2.8" when SHA3_256.IsSupported => HashAlgorithmName.SHA3_256,
            "2.16.840.1.101.3.4.2.9" when SHA3_384.IsSupported => HashAlgorithmName.SHA3_384,
            "2.16.840.1.101.3.4.2.10" when SHA3_512.IsSupported => HashAlgorithmName.SHA3_512,

            // weak ones: the policy of the validator refuses them, unless the caller allows them
            "1.3.14.3.2.26" => HashAlgorithmName.SHA1,
            "1.2.840.113549.2.5" => HashAlgorithmName.MD5,
            _ => null
        };
    }
}
