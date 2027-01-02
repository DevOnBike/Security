namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// A document read from a stream: used in place when the stream is seekable, otherwise first spooled to a
    /// temporary file (not to memory), so that a large document never has to fit in the managed heap.
    /// </summary>
    internal sealed class SourceDocument : IDisposable
    {
        private readonly FileStream? _spool;

        public SourceDocument(PdfBytes bytes, FileStream? spool)
        {
            Bytes = bytes;
            _spool = spool;
        }

        public PdfBytes Bytes { get; }

        public void Dispose() => _spool?.Dispose();
    }
}
