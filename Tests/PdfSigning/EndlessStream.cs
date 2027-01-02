namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// Never reaches its end. To keep a broken validator from eating the test machine's memory it throws (an
    /// exception type the validator does not document) once far more was read than any limit used in these tests.
    /// </summary>
    internal sealed class EndlessStream(bool claimsToBeShort) : Stream
    {
        private const long Guard = 64L * 1024 * 1024;

        public long BytesGiven { get; private set; }

        public override bool CanRead => true;

        public override bool CanSeek => claimsToBeShort;

        public override bool CanWrite => false;

        public override long Length => claimsToBeShort ? 10 : throw new NotSupportedException();

        public override long Position { get => claimsToBeShort ? 0 : throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (BytesGiven > Guard)
            {
                throw new InvalidOperationException("Test guard: the validator read far past its limit.");
            }

            Array.Fill(buffer, (byte)'%', offset, count);
            BytesGiven += count;

            return count;
        }

        public override void Flush() { }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
