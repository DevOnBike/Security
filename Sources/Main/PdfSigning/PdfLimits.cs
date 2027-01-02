using DevOnBike.Heimdall.Exceptions;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// Bounds applied while reading PDF files, which may come from untrusted parties. A file that exceeds one of
    /// them is rejected with <see cref="MalformedPdfException"/> instead of exhausting stack, memory or CPU. The bounds on a
    /// public key are the exception: a key above them makes a signature or a time stamp invalid, with the reason in the
    /// result, and makes a time-stamp client raise <see cref="InvalidTimestampException"/>.
    /// </summary>
    internal static class PdfLimits
    {
        /// <summary>Nesting of arrays and dictionaries the scanner follows (the scanner is recursive, so this protects the stack).</summary>
        public const int MaxNesting = 64;

        /// <summary>Decoded size of one structural stream (cross-reference or object stream).</summary>
        public const int MaxDecodedStream = 64 * 1024 * 1024;

        /// <summary>Decoded bytes of all structural streams of one document together.</summary>
        public const int MaxDecodedTotal = 128 * 1024 * 1024;

        /// <summary>Raw (encoded) size of one structural stream.</summary>
        public const int MaxRawStream = 64 * 1024 * 1024;

        /// <summary>Cross-reference entries of one document.</summary>
        public const int MaxXrefEntries = 4_000_000;

        /// <summary>Parsed objects kept in the per-document cache.</summary>
        public const int MaxCachedObjects = 20_000;

        /// <summary>Signatures validated in one document.</summary>
        public const int MaxSignatures = 100;

        /// <summary>
        /// Certificates of one signature (or one timestamp token) handed to chain building. Real signatures carry a handful;
        /// hundreds of look-alike authorities make the operating system's chain engine slow or make it fail.
        /// </summary>
        public const int MaxChainCertificates = 50;

        /// <summary>
        /// Default of <see cref="PdfValidationOptions.MaxDocumentLength"/>: the size of a document the validator reads into
        /// memory. Unlike the other bounds the caller can change this one, because it depends on the documents an application expects.
        /// </summary>
        public const long DefaultMaxDocumentLength = 256L * 1024 * 1024;

        /// <summary>
        /// Largest RSA modulus, in bits, of a certificate from a document or from a time-stamp answer that a CMS library
        /// gets. Bouncy Castle 2.7.0 checks the modulus before the signature: 0.5 seconds for 8192 bits and 4.1 seconds
        /// for 16 384 (measured on 2027-01-02).
        /// </summary>
        public const int MaxRsaKeyBits = 8192;

        /// <summary>Largest RSA public exponent, in bits (the bound of FIPS 186-5). A longer one makes each verification as slow as a signature.</summary>
        public const int MaxRsaExponentBits = 256;

        /// <summary>Largest DSA prime <c>p</c>, in bits (the largest size of FIPS 186-4).</summary>
        public const int MaxDsaKeyBits = 3072;

        /// <summary>Largest DSA prime <c>q</c>, in bits (the largest size of FIPS 186-4). Bouncy Castle raises a number to this power to check the key.</summary>
        public const int MaxDsaSubgroupBits = 256;
    }
}
