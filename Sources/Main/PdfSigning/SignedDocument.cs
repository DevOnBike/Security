using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// A document whose signatures are checked, with what the checks share.
    ///
    /// <para>Each signature covers the document from its first byte, and a later one covers the earlier ones too. A digest for
    /// each of them from the start read a document of 48 MB with 100 signatures 100 times. Here the bytes before the gaps
    /// are read once for each digest algorithm: the digest up to each gap is kept, and a signature adds only the bytes
    /// behind its own gap. In a document that was signed again and again these parts do not overlap.</para>
    /// </summary>
    internal sealed class SignedDocument : IDisposable
    {
        private readonly byte[] _pdf;
        private readonly int[] _gapStarts;
        private readonly int _lastByte;
        private readonly Dictionary<HashAlgorithmName, Dictionary<int, IncrementalHash>> _beforeGaps = new();
        private readonly HashSet<string> _keys = new(StringComparer.Ordinal);

        /// <param name="pdf">The whole document.</param>
        /// <param name="gapStarts">Where the <c>/Contents</c> gaps of its signatures start, in any order.</param>
        public SignedDocument(byte[] pdf, IEnumerable<int> gapStarts)
        {
            _pdf = pdf;
            _gapStarts = [.. gapStarts.Distinct().Order()];
            _lastByte = pdf.AsSpan().LastIndexOfAnyExcept("\r\n \t\0"u8);

            Budget = new PdfSignatureBudget(pdf.LongLength);
        }

        public PdfSignatureBudget Budget { get; }

        /// <summary>
        /// The certificates that Bouncy Castle has for this document. An equal certificate of another signature is replaced
        /// by the first one, because that object keeps the key that Bouncy Castle has checked already.
        /// </summary>
        public HashSet<Org.BouncyCastle.X509.X509Certificate> BouncyCastleCertificates { get; } = [];

        /// <summary>Whether nothing but white space follows the bytes that end at <paramref name="end"/>.</summary>
        public bool EndsAt(long end) => end > _lastByte;

        /// <summary>The digest of the bytes of <paramref name="range"/>.</summary>
        public byte[] Digest(HashAlgorithmName algorithm, PdfByteRange range)
        {
            if (!_beforeGaps.TryGetValue(algorithm, out var beforeGaps))
            {
                beforeGaps = [];
                _beforeGaps.Add(algorithm, beforeGaps);

                ReadUpToEachGap(algorithm, beforeGaps);
            }

            Budget.Spend(range.TailLength);

            using var hash = beforeGaps[range.GapStart].Clone();

            hash.AppendData(_pdf, range.GapEnd, range.TailLength);

            return hash.GetHashAndReset();
        }

        /// <summary>A copy of the bytes of <paramref name="range"/>, for a signature that a library must read itself.</summary>
        /// <param name="range">The bytes.</param>
        /// <param name="workPerByte">What the library makes of one byte, in bytes of a digest.</param>
        public byte[] Copy(PdfByteRange range, long workPerByte)
        {
            Budget.Spend(workPerByte * ((long)range.GapStart + range.TailLength));

            var content = new byte[range.GapStart + range.TailLength];

            Buffer.BlockCopy(_pdf, 0, content, 0, range.GapStart);
            Buffer.BlockCopy(_pdf, range.GapEnd, content, range.GapStart, range.TailLength);

            return content;
        }

        /// <summary>
        /// Counts the key of <paramref name="certificate"/>, which passed <see cref="PublicKeyBounds"/>, before a library checks
        /// it and a signature with it. The check of a key counts once for a certificate that the document has more than once.
        /// </summary>
        public void CountKey(X509Certificate2 certificate)
        {
            var (modulus, exponent) = PublicKeyBounds.RsaBits(certificate);

            Budget.Spend(PdfSignatureBudget.VerificationWork(modulus, exponent));

            if (modulus > 0 && _keys.Add(certificate.GetCertHashString(HashAlgorithmName.SHA256)))
            {
                Budget.AddRsaKey(modulus);
            }
        }

        public void Dispose()
        {
            foreach (var hash in _beforeGaps.Values.SelectMany(x => x.Values))
            {
                hash.Dispose();
            }

            _beforeGaps.Clear();
        }

        private void ReadUpToEachGap(HashAlgorithmName algorithm, Dictionary<int, IncrementalHash> beforeGaps)
        {
            using var hash = IncrementalHash.CreateHash(algorithm);
            var position = 0;

            foreach (var gap in _gapStarts)
            {
                Budget.Spend(gap - position);

                hash.AppendData(_pdf, position, gap - position);
                beforeGaps.Add(gap, hash.Clone());

                position = gap;
            }
        }
    }
}
