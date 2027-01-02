using DevOnBike.Heimdall.Exceptions;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// The work that the signatures of one document may cost their reader. A limit for one signature does not bound a
    /// document: each of its signatures can cover the same bytes in another way, or bring a key of the largest size.
    /// A document that spends the budget is refused with <see cref="MalformedPdfException"/>.
    /// </summary>
    internal sealed class PdfSignatureBudget
    {
        private long _bytes;
        private long _keys = PdfLimits.MaxKeyWork;

        /// <param name="length">The length of the document in bytes.</param>
        public PdfSignatureBudget(long length)
        {
            _bytes = PdfLimits.MinSignatureWork + PdfLimits.MaxSignatureWorkPerByte * length;
        }

        /// <summary>Counts work that costs as much as the digest of <paramref name="bytes"/> bytes, before it is done.</summary>
        public void Spend(long bytes)
        {
            _bytes -= bytes;

            MalformedPdfException.ThrowIfSignaturesCostTooMuch(_bytes < 0);
        }

        /// <summary>
        /// Counts an RSA key of <paramref name="bits"/> bits before a library gets it. The check of a key takes a time that
        /// grows with the cube of its size.
        /// </summary>
        public void AddRsaKey(int bits)
        {
            _keys -= KeyWork(bits);

            MalformedPdfException.ThrowIfKeysCostTooMuch(_keys < 0);
        }

        /// <summary>The cost of an RSA key; one of 1024 bits costs 1, and one of 4096 bits 64.</summary>
        internal static long KeyWork(long bits) => bits * bits * bits / (1024L * 1024 * 1024);

        /// <summary>
        /// The cost of one signature check with an RSA key, in bytes of a digest. The usual exponent has 17 bits, and the largest
        /// one 256: with 8192 bits that is a check of 20 ms, which costs as much as 8 MB (Bouncy Castle 2.7.0, measured on 2027-01-02).
        /// </summary>
        internal static long VerificationWork(long modulusBits, long exponentBits) => modulusBits * modulusBits * exponentBits / 2048;
    }
}
