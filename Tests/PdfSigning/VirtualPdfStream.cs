using System.Text;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// A valid document of any length that is not in memory: three objects, then spaces, then the cross-reference table at the
    /// end. <paramref name="pageExtras"/> bytes more are in the page dictionary, which a signature writes again.
    /// </summary>
    internal sealed class VirtualPdfStream(long length, int pageExtras) : Stream
    {
        private readonly (byte[] Head, byte[] End) _parts = Build(length, pageExtras);

        public override bool CanRead => true;

        public override bool CanSeek => true;

        public override bool CanWrite => false;

        public override long Length => length;

        public override long Position { get; set; }

        private static (byte[] Head, byte[] End) Build(long length, int pageExtras)
        {
            var small = Encoding.Latin1.GetString(TestPdf.Create(pageExtras: $"/X ({new string('A', pageExtras)})"));
            var xref = small.LastIndexOf("xref\n0 ", StringComparison.Ordinal);
            var table = small[xref..(small.LastIndexOf("startxref", StringComparison.Ordinal))];
            var offsetLength = length.ToString().Length;
            var endLength = table.Length + "startxref\n".Length + offsetLength + "\n%%EOF\n".Length;
            var end = $"{table}startxref\n{(length - endLength).ToString($"D{offsetLength}")}\n%%EOF\n";

            return (Encoding.Latin1.GetBytes(small[..xref]), Encoding.Latin1.GetBytes(end));
        }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            var count = (int)Math.Min(buffer.Length, length - Position);

            buffer[..count].Fill((byte)' ');
            Copy(_parts.Head, 0, buffer[..count]);
            Copy(_parts.End, length - _parts.End.Length, buffer[..count]);

            Position += count;

            return count;
        }

        /// <summary>Writes the bytes of <paramref name="part"/>, which starts at <paramref name="start"/> of the document, that lie in the window.</summary>
        private void Copy(byte[] part, long start, Span<byte> window)
        {
            var from = Math.Max(start, Position);
            var to = Math.Min(start + part.Length, Position + window.Length);

            if (from < to)
            {
                part.AsSpan((int)(from - start), (int)(to - from)).CopyTo(window[(int)(from - Position)..]);
            }
        }

        public override void Flush() { }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
