using DevOnBike.Heimdall.Exceptions;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// The work that the parser may do for one document: how many bytes its scanners read, how many bytes its
    /// structural streams give when they are decoded, and how many dictionary entries it makes.
    ///
    /// <para>The limits of one object (nesting, size of a stream) do not bound a document. Objects can lie over one another,
    /// and thousands of references can name one array or one damaged stream, so a file of a few hundred kilobytes
    /// made the parser read gigabytes. A file of a real program is read a few times at most; the budget is a multiple of its
    /// length. It is counted where the bytes are read (<see cref="PdfScanner"/>, <see cref="PdfBytes.IndexOf"/>), so a new
    /// walk over a document is inside it without a line of its own.</para>
    ///
    /// <para>A document that spends the budget is refused with <see cref="MalformedPdfException"/>, also where the parser skips an
    /// unreadable part: see <see cref="IsSpent"/>.</para>
    /// </summary>
    internal sealed class PdfReadBudget
    {
        private long _readable;
        private long _decoded;
        private int _entries;

        /// <param name="length">The length of the document in bytes.</param>
        public PdfReadBudget(long length)
        {
            _readable = PdfLimits.MinReadBudget + PdfLimits.MaxReadsPerByte * length;
        }

        /// <summary>No more work for this document. A caller that skips unreadable parts stops here and refuses the document.</summary>
        public bool IsSpent => _readable < 0 || _decoded > PdfLimits.MaxDecodedTotal || _entries > PdfLimits.MaxDictionaryEntries;

        /// <summary>Counts bytes that were read, or that a step is about to copy.</summary>
        public void Read(long count)
        {
            _readable -= count;

            MalformedPdfException.ThrowIfReadManyTimes(_readable < 0);
        }

        /// <summary>
        /// Counts bytes that a structural stream gave, also those of a stream that is refused later. They are bytes of the
        /// document from then on, so they can be read as often as the others.
        /// </summary>
        public void Decode(int count)
        {
            _decoded += count;

            MalformedPdfException.ThrowIfStreamsAreTooLarge(_decoded > PdfLimits.MaxDecodedTotal);

            _readable += PdfLimits.MaxReadsPerByte * count;
        }

        /// <summary>Counts one more entry of a dictionary.</summary>
        public void AddEntry()
        {
            _entries++;

            MalformedPdfException.ThrowIfTooManyEntries(_entries > PdfLimits.MaxDictionaryEntries);
        }
    }
}
