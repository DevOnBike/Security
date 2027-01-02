using DevOnBike.Heimdall.Exceptions;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// Bounds applied while reading PDF files, which may come from untrusted parties. A file that exceeds one of
    /// them is rejected with <see cref="MalformedPdfException"/> instead of exhausting stack, memory or CPU. The bounds on one
    /// public key and on one CMS structure are the exception: a key or a structure above them makes a signature or a time
    /// stamp invalid, with the reason in the result, and such a key makes a time-stamp client raise
    /// <see cref="InvalidTimestampException"/>.
    /// </summary>
    internal static class PdfLimits
    {
        /// <summary>Nesting of arrays and dictionaries the scanner follows (the scanner is recursive, so this protects the stack).</summary>
        public const int MaxNesting = 64;

        /// <summary>Decoded size of one structural stream (cross-reference or object stream).</summary>
        public const int MaxDecodedStream = 64 * 1024 * 1024;

        /// <summary>Decoded bytes of all structural streams of one document together.</summary>
        public const int MaxDecodedTotal = 128 * 1024 * 1024;

        /// <summary>
        /// How often the scanners may read each byte of a document, on average. One pass reads an object, a second and a
        /// third one read an array or a dictionary inside it again (<see cref="PdfReadBudget"/>).
        /// </summary>
        public const long MaxReadsPerByte = 4;

        /// <summary>
        /// What one value costs on top of its bytes. It is the length of the longest delimiters (<c>&lt;&lt;&gt;&gt;</c>): without
        /// it an array of <c>[]</c> or <c>/</c> is free, and a value of one byte takes more time than a byte.
        /// </summary>
        public const int ReadsPerValue = 4;

        /// <summary>
        /// What a damaged part costs that the walk over a form skips, on top of its bytes: an exception takes about as long as
        /// reading this number of bytes.
        /// </summary>
        public const int ReadsPerSkip = 512;

        /// <summary>The bytes that the scanners may read for a small document, on top of <see cref="MaxReadsPerByte"/>.</summary>
        public const long MinReadBudget = 16 * 1024 * 1024;

        /// <summary>
        /// Entries of all dictionaries that are read from one document. An entry takes about 60 bytes of memory and as little
        /// as two bytes of the file, so the size of the file does not bound the memory.
        /// </summary>
        public const int MaxDictionaryEntries = 2_000_000;

        /// <summary>Raw (encoded) size of one structural stream.</summary>
        public const int MaxRawStream = 64 * 1024 * 1024;

        /// <summary>Cross-reference entries of one document.</summary>
        public const int MaxXrefEntries = 4_000_000;

        /// <summary>Parsed objects kept in the per-document cache.</summary>
        public const int MaxCachedObjects = 20_000;

        /// <summary>
        /// The bytes of one text of a signature dictionary (<c>/Name</c>, <c>/Reason</c>, <c>/Location</c>, <c>/M</c>, <c>/SubFilter</c>).
        /// The result holds these texts for each signature, and many fields can share one dictionary.
        /// </summary>
        public const int MaxSignatureText = 256 * 1024;

        /// <summary>
        /// Fields of one form, counted where a parent or the form lists them. A form above it is refused. The budget of the
        /// parser (<see cref="PdfReadBudget"/>) bounds the bytes; this bounds the steps that read few bytes.
        /// </summary>
        public const int MaxFormFields = 500_000;

        /// <summary>Signatures validated in one document.</summary>
        public const int MaxSignatures = 100;

        /// <summary>
        /// The work that the signatures of a small document may cost, in bytes of a digest
        /// (<see cref="PdfSignatureBudget"/>), on top of <see cref="MaxSignatureWorkPerByte"/>.
        /// </summary>
        public const long MinSignatureWork = 256 * 1024 * 1024;

        /// <summary>
        /// How often the signatures of a document may make the reader digest each of its bytes, on average. A document that was
        /// signed again and again costs one pass for each digest algorithm and one more (<see cref="SignedDocument"/>).
        /// </summary>
        public const long MaxSignatureWorkPerByte = 8;

        /// <summary>
        /// What a byte costs that is copied for a library, which digests it again. The unit is a byte of a digest at 300 MB in a
        /// second.
        /// </summary>
        public const long WorkPerCopiedByte = 2;

        /// <summary>
        /// The same for a digest algorithm that is not known to be fast (<see cref="SignerAlgorithms.IsFastDigest"/>): Bouncy Castle
        /// computes MD2 at 14 MB in a second (measured on 2027-01-02).
        /// </summary>
        public const long WorkPerSlowlyDigestedByte = 32;

        /// <summary>What a byte of a CMS structure costs: a library decodes about 25 MB of a certificate in a second.</summary>
        public const long WorkPerCmsByte = 16;

        /// <summary>
        /// What one element of the lists of a CMS structure costs on top of its bytes. On Windows the platform asks the system for the name of each
        /// identifier that it does not know: 14 microseconds for each element of 3300 attributes without a value (measured on
        /// 2027-01-02).
        /// </summary>
        public const long WorkPerCmsPart = 4096;

        /// <summary>Encoded size of one CMS structure (a signature with its certificates, revocation data and time stamp).</summary>
        public const int MaxCmsLength = 16 * 1024 * 1024;

        /// <summary>Elements in the lists of one CMS structure. A real signature has fewer than one hundred.</summary>
        public const int MaxCmsParts = 10_000;

        /// <summary>
        /// The work for the RSA keys of one document (<see cref="PdfSignatureBudget.KeyWork"/>). Bouncy Castle checks each
        /// key before it uses the key: 12 ms for 2048 bits, 74 ms for 4096 and 540 ms for 8192 (measured on 2027-01-02). The
        /// number is a hundred signers and a few time-stamp authorities with keys of 4096 bits.
        /// </summary>
        public const long MaxKeyWork = 108 * 64;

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
