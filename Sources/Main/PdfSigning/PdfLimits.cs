namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// Bounds applied while reading PDF files, which may come from untrusted parties. A file that exceeds one of
    /// them is rejected with <see cref="FormatException"/> instead of exhausting stack, memory or CPU.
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
    }
}
